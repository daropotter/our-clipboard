//! Leaving the group: what this device does for itself, and how the others hear of it.
//!
//! ```text
//! 1  <profile>/membership/farewell   written: the head it leaves at, its notice, whom to tell
//! 2  the membership database and its creation record are deleted
//! 3  a member says that it knows     the file names one less, and is deleted after the last one
//! ```
//!
//! **The file decides.** From step 1 on, this device is no member any more: [`super::pending::LocalGroup::open`] finishes step 2
//! before anything else looks at the group. A store which has moved on since is another membership, after
//! a new pairing, and is not touched.
//!
//! Nothing here needs a connection, and leaving does not wait for one. The notice is signed at step 1,
//! because the device which has left keeps nothing else of the group. A member which has stored it passes it
//! on, see [`super::exchange`]. But it may be the one which meets nobody any more, so this device goes on
//! until each of them has said that it knows.
use super::{
    exchange::{self, Answer},
    store::{self, MembershipStore, StoreError},
    *,
};
use crate::{
    freshness,
    transport::outbound::{self, AccessToken, ApprovedPair, RelayError},
};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const FILE: &str = "farewell";
const MAGIC: &[u8; 5] = b"OCFW\x01";
const DIGEST_DOMAIN: &[u8] = b"our-clipboard/farewell/v1\0";
const HEAD: usize = 5 + 32 + 32 + 32;
const DIGEST: usize = 32;
/// How long [`Goodbye::tell`] looks for members. A running client waits for a member nearly all the time,
/// with short pauses at first and of up to five minutes later.
const TELL_FOR: Duration = Duration::from_secs(if cfg!(test) { 30 } else { 120 });
const RETRY_DELAY: Duration = Duration::from_secs(1);
const TCP_WAIT: Duration = Duration::from_secs(5);

/// What the others are to hear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Goodbye {
    pub(crate) notice: LeaveNotice,
    /// Of the revision which had added this device.
    height: u64,
    /// The members which it trusted and which have not said yet that they know.
    pub(crate) peers: Vec<[u8; 32]>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Farewell {
    owner: [u8; 32],
    group: GroupId,
    head: RevisionId,
    /// None if nobody has to hear of it: this device was alone, or was removed before.
    pub goodbye: Option<Goodbye>,
}
impl Farewell {
    fn new(store: &MembershipStore, identity: &DeviceIdentity) -> Result<Self, StoreError> {
        let (own, head) = (identity.public_key(), store.head()?);
        let chain = store.chain()?;
        let mut peers = store.trusted_members()?;
        let is_member = peers.remove(&own);
        let admission = chain.admission(head, &own);
        let goodbye = match admission.and_then(|id| Some((id, chain.revision(id)?))) {
            Some((admitted_at, body)) if is_member && !peers.is_empty() => Some(Goodbye {
                notice: LeaveNotice::sign(identity, store.group(), admitted_at, head),
                height: body.height,
                peers: peers.into_iter().collect(),
            }),
            _ => None,
        };
        Ok(Self {
            owner: own,
            group: store.group(),
            head,
            goodbye,
        })
    }

    /// Replaces an earlier one. Only the last group which was left can still be told.
    fn save(&self, profile: &Path) -> Result<(), StoreError> {
        let directory = profile.join(store::DIRECTORY);
        let mut bytes = [&MAGIC[..], &self.owner, &self.group.0, &self.head.0].concat();
        if let Some(goodbye) = &self.goodbye {
            bytes.extend(goodbye.notice.to_wire());
            bytes.extend(goodbye.height.to_be_bytes());
            bytes.extend(goodbye.peers.iter().flatten());
        }
        bytes.extend(hash(DIGEST_DOMAIN, &bytes));
        let mut file = crate::private::temp_in(&directory).map_err(|_| StoreError::Storage)?;
        file.write_all(&bytes)
            .and_then(|()| file.as_file().sync_all())
            .map_err(|_| StoreError::Storage)?;
        file.persist(directory.join(FILE))
            .map_err(|_| StoreError::Storage)?;
        Ok(freshness::sync(&directory)?)
    }

    pub fn load(profile: &Path, owner: [u8; 32]) -> Result<Option<Self>, StoreError> {
        const FIXED: usize = NOTICE_BYTES + 8;
        let path = profile.join(store::DIRECTORY).join(FILE);
        if !store::private_file(&path)? {
            return Ok(None);
        }
        let limit = HEAD + FIXED + MAX_MEMBERS * 32 + DIGEST;
        let mut bytes = Vec::new();
        let file = match crate::private::open(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            file => file.map_err(|_| StoreError::Storage)?,
        };
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StoreError::Storage)?;
        if bytes.len() < HEAD + DIGEST || bytes.len() > limit || bytes[..4] != MAGIC[..4] {
            return Err(StoreError::InvalidState);
        }
        if bytes[4] != MAGIC[4] {
            return Err(StoreError::UnsupportedVersion);
        }
        let (content, digest) = bytes.split_at(bytes.len() - DIGEST);
        if hash(DIGEST_DOMAIN, content) != *digest {
            return Err(StoreError::InvalidState);
        }
        let field = |at: usize| -> [u8; 32] { content[at..at + 32].try_into().expect("32 bytes") };
        if field(5) != owner {
            return Err(StoreError::WrongScope);
        }
        let group = GroupId(field(37));
        let goodbye = match &content[HEAD..] {
            [] => None,
            said => {
                let (said, peers) = said
                    .split_at_checked(FIXED)
                    .ok_or(StoreError::InvalidState)?;
                let (notice, height) = said.split_at(NOTICE_BYTES);
                let notice =
                    LeaveNotice::from_wire(notice).map_err(|_| StoreError::InvalidState)?;
                let (peers, rest) = peers.as_chunks::<32>();
                let valid = notice.device == owner && notice.verify(group).is_ok();
                if !valid || !rest.is_empty() || peers.is_empty() {
                    return Err(StoreError::InvalidState);
                }
                Some(Goodbye {
                    notice,
                    height: u64::from_be_bytes(height.try_into().expect("8 bytes")),
                    peers: peers.to_vec(),
                })
            }
        };
        Ok(Some(Self {
            owner,
            group,
            head: RevisionId(field(69)),
            goodbye,
        }))
    }

    /// These members know it now, or have removed this device themselves. Returns the others. If the file is about something else meanwhile, or
    /// is not there any more, there are none.
    pub fn heard(
        profile: &Path,
        owner: [u8; 32],
        notice: &LeaveNotice,
        told: &[[u8; 32]],
    ) -> Result<Vec<[u8; 32]>, StoreError> {
        let Some(mut farewell) = Self::load(profile, owner)? else {
            return Ok(Vec::new());
        };
        let goodbye = farewell.goodbye.as_mut();
        let Some(goodbye) = goodbye.filter(|goodbye| goodbye.notice == *notice) else {
            return Ok(Vec::new());
        };
        goodbye.peers.retain(|peer| !told.contains(peer));
        let left = goodbye.peers.clone();
        if left.is_empty() {
            Self::discard(profile)?;
        } else if !told.is_empty() {
            farewell.save(profile)?;
        }
        Ok(left)
    }

    /// The members of another group than this one which have not said that they know. Leaving this one as well
    /// drops the notice for them.
    pub fn waiting(
        profile: &Path,
        owner: [u8; 32],
        group: GroupId,
    ) -> Result<Vec<[u8; 32]>, StoreError> {
        let earlier = Self::load(profile, owner)?.filter(|farewell| farewell.group != group);
        let goodbye = earlier.and_then(|farewell| farewell.goodbye);
        Ok(goodbye.map_or(Vec::new(), |goodbye| goodbye.peers))
    }

    /// Another process can do the same at any moment, also between the steps here.
    pub fn discard(profile: &Path) -> Result<(), StoreError> {
        let directory = profile.join(store::DIRECTORY);
        if store::private_file(&directory.join(FILE))? {
            match fs::remove_file(directory.join(FILE)) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                removed => removed.map_err(|_| StoreError::Storage)?,
            }
            freshness::sync(&directory)?;
        }
        Ok(())
    }
}

/// Lets tests end the process between two effects.
fn crash_point() {
    #[cfg(test)]
    store::tests::crash_point();
}

/// Leaves the group of this store. Afterwards the profile has none, and can create or join one.
pub(crate) fn leave(
    profile: &Path,
    store: MembershipStore,
    identity: &DeviceIdentity,
) -> Result<Farewell, StoreError> {
    let farewell = Farewell::new(&store, identity)?;
    crash_point();
    farewell.save(profile)?;
    crash_point();
    store.erase(profile)?;
    crash_point();
    if farewell.goodbye.is_none() {
        Farewell::discard(profile)?;
    }
    Ok(farewell)
}

/// Finishes a leave which was interrupted. `opened` is what the store has said; the result takes its place.
pub(super) fn settle(
    profile: &Path,
    owner: [u8; 32],
    opened: Result<MembershipStore, StoreError>,
) -> Result<MembershipStore, StoreError> {
    // Whatever else is wrong with the store is reported as such.
    if !matches!(
        opened,
        Ok(_) | Err(StoreError::NotInitialized | StoreError::Missing)
    ) {
        return opened;
    }
    let farewell = Farewell::load(profile, owner);
    if matches!(opened, Err(StoreError::NotInitialized))
        && matches!(farewell, Ok(Some(_)) | Err(StoreError::InvalidState))
    {
        // The old leave may have finished, and this device may have joined again since the open.
        match MembershipStore::open(profile, owner) {
            Ok(_) => return Err(StoreError::Busy),
            Err(StoreError::NotInitialized) => {}
            Err(error) => return Err(error),
        }
    }
    let farewell = match farewell {
        Ok(Some(farewell)) => farewell,
        // Another process can have finished it since the store was opened.
        Ok(None) if matches!(opened, Err(StoreError::Missing)) => {
            return MembershipStore::open(profile, owner);
        }
        Ok(None) => return opened,
        // Without a store there is nothing left to be finished, and nobody is told.
        Err(StoreError::InvalidState) if matches!(opened, Err(StoreError::NotInitialized)) => {
            Farewell::discard(profile)?;
            return opened;
        }
        Err(error) => return Err(error),
    };
    match opened {
        Ok(store) if store.group() != farewell.group => return Ok(store),
        // It has joined this group again, so nobody has to hear that it had left.
        Ok(store) if store.head()? != farewell.head => {
            Farewell::discard(profile)?;
            return Ok(store);
        }
        Ok(store) => store.erase(profile)?,
        Err(StoreError::Missing) => MembershipStore::erase_rest(profile, owner, farewell.group)?,
        Err(_) => {}
    }
    if farewell.goodbye.is_none() {
        Farewell::discard(profile)?;
    }
    Err(StoreError::NotInitialized)
}

/// What came of telling the others.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Met {
    /// They have said that they know.
    pub told: Vec<[u8; 32]>,
    /// They were met, but with an earlier version, which cannot be told.
    pub older: Vec<[u8; 32]>,
    /// For them the notice is about an earlier membership of this device.
    pub later: Vec<[u8; 32]>,
    /// They have removed this device already, so they never take the notice, and need not.
    pub removed: Vec<[u8; 32]>,
    /// Why nobody could be met at all, if that was because of the relay.
    pub trouble: Option<RelayError>,
}
pub(crate) struct Relay<'a> {
    pub url: &'a str,
    pub token: Arc<AccessToken>,
    pub outer: Arc<rustls::ClientConfig>,
}
enum Heard {
    Yes,
    TooOld,
    OfEarlier,
    Removed,
}
impl Goodbye {
    /// Looks for all members at once, until each of them has said that it knows, the time is over, the relay
    /// refuses this device, or the user has cancelled it. `settled` gets each member which need not be looked for
    /// again as soon as it has said so: it may not repeat that before its client starts again.
    pub fn tell(
        &self,
        identity: &Arc<DeviceIdentity>,
        relay: &Relay<'_>,
        mut cancelled: impl FnMut() -> bool,
        mut settled: impl FnMut([u8; 32]),
    ) -> Met {
        let (stop, joined) = (Arc::new(AtomicBool::new(false)), Arc::default());
        let until = Instant::now() + TELL_FOR;
        let mut all = Met::default();
        let mut last = None;
        thread::scope(|scope| {
            let (sender, met) = mpsc::channel();
            for peer in &self.peers {
                let (sender, stop, joined) = (sender.clone(), stop.clone(), &joined);
                scope.spawn(move || {
                    while !stop.load(Ordering::Relaxed) && Instant::now() < until {
                        let heard = self.meet(identity, relay, *peer, (&stop, joined), until);
                        match heard {
                            Ok(None) => {}
                            // The attempt was only cut off.
                            Err(_) if stop.load(Ordering::Relaxed) => return,
                            Ok(Some(heard)) => {
                                let _ = sender.send(Ok((*peer, heard)));
                                return;
                            }
                            Err(error) => {
                                let _ = sender.send(Err(error));
                            }
                        }
                        thread::sleep(RETRY_DELAY);
                    }
                });
            }
            drop(sender);
            // Until all of them have ended. What was said while this was being cancelled still counts.
            loop {
                if cancelled() {
                    stop.store(true, Ordering::Relaxed);
                }
                match met.recv_timeout(Duration::from_millis(50)) {
                    Ok(Ok((peer, Heard::Yes))) => {
                        settled(peer);
                        all.told.push(peer);
                    }
                    Ok(Ok((peer, Heard::TooOld))) => all.older.push(peer),
                    Ok(Ok((peer, Heard::OfEarlier))) => all.later.push(peer),
                    Ok(Ok((peer, Heard::Removed))) => {
                        settled(peer);
                        all.removed.push(peer);
                    }
                    // To try again cannot help. No absent member causes either of them.
                    Ok(Err(error @ (RelayError::Authentication | RelayError::Configuration))) => {
                        all.trouble = Some(error);
                        stop.store(true, Ordering::Relaxed);
                    }
                    Ok(Err(error)) => last = Some(error),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        });
        // Whoever was in a room there has only not found the member.
        if !joined.load(Ordering::Relaxed) {
            all.trouble = all.trouble.or(last);
        }
        all
    }

    /// None if the member was not met, or has not answered.
    fn meet(
        &self,
        identity: &Arc<DeviceIdentity>,
        relay: &Relay<'_>,
        peer: [u8; 32],
        (stop, joined): (&Arc<AtomicBool>, &Arc<AtomicBool>),
        until: Instant,
    ) -> Result<Option<Heard>, RelayError> {
        let control = outbound::SetupControl {
            until,
            cancel: stop.clone(),
            finished: Arc::default(),
        };
        let patience = outbound::Patience {
            tcp_wait: TCP_WAIT,
            joined: joined.clone(),
        };
        let pair = ApprovedPair::in_group(identity.clone(), self.notice.group, peer)?;
        let (mut input, mut output, _guard) = outbound::connect_pair_controlled(
            &pair,
            relay.url,
            &relay.token,
            relay.outer.clone(),
            Some(&control),
            Some(&patience),
        )?;
        if outbound::group_version(&input)? < 3 {
            return Ok(Some(Heard::TooOld));
        }
        let (goodbye, (sender, told)) = (self.clone(), mpsc::sync_channel(1));
        // Dropping the guard ends the transport, and with it this thread.
        thread::spawn(move || {
            let Goodbye { notice, height, .. } = goodbye;
            let said = exchange::say_goodbye(&notice, height, &peer, &mut input, &mut output);
            let _ = sender.send(match said {
                Ok(Answer::Stored) => Some(Heard::Yes),
                Ok(Answer::NoEffect) => Some(Heard::OfEarlier),
                Ok(Answer::Removed) => Some(Heard::Removed),
                _ => None,
            });
        });
        while !stop.load(Ordering::Relaxed) && Instant::now() < until {
            match told.recv_timeout(Duration::from_millis(25)) {
                Ok(heard) => return Ok(heard),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
        Ok(None)
    }
}
#[cfg(test)]
pub(crate) mod tests;
