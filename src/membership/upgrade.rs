//! From an approved pair to a group of the same two devices.
//!
//! **One order across the switch.** The sessions of a pair and those of a group keep their counters
//! apart, because their events name different groups. A group which started to count from zero would
//! make its first copies look older than the last ones of the pair. [`continue_clock`] therefore
//! raises the group's logical clock to the pair's before each group session. The pair's own state
//! is only read, so the approval keeps working, with its counters where they were.
use super::GroupId;
use crate::{
    events::SessionId,
    freshness::{PeerState, PeerStateStatus, ReceiverBinding, ReceiverSession, StateError},
    identity::DeviceId,
};
use std::path::Path;
#[cfg(test)]
mod tests;

/// Raises the stored clock of `group` to that of every approved pair this device has formed with
/// one of `members`; it never lowers it. Repeating it is harmless, so an interruption needs no
/// recovery, and copies made with the pair in between are counted as well.
///
/// No session of this profile may be running. A pair without stored counters has nothing to
/// continue. Counters which are lost or damaged are an error, as they are for the pair itself.
#[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
pub(crate) fn continue_clock(
    profile: &Path,
    own: [u8; 32],
    group: GroupId,
    members: impl IntoIterator<Item = [u8; 32]>,
) -> Result<(), StateError> {
    let mut clock = 0;
    for member in members {
        if PeerState::inspect(profile, own, member)? != PeerStateStatus::Absent {
            clock = clock.max(PeerState::acquire(profile, own, member)?.watermark());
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
