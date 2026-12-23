//! How far a logical (Lamport) clock may be, judged by this computer's date and time.
//!
//! A Lamport clock takes over whatever a peer states, so without a limit one absurd value leaves
//! no room for later copies. A limit relative to the own clock is not enough: a member which sends
//! a value just inside it to one device only moves that device out of the reach of all others, and
//! can repeat the step. So the limit is absolute, and every device computes it alike:
//!
//! ```text
//! ceiling = (unix_ms + SLACK_MS) << TICK_BITS
//! ```
//!
//! **This is the only use of the wall clock in the ordering, and it never judges an age.** It says
//! whether a *counter* is plausible. Whether text is too old follows from boot clocks and signed
//! clock replies alone (see the parent module); a wrong date changes no TTL.
//!
//! **Room.** The ceiling rises by 65,536 ticks each millisecond. A clock ticks once for each local
//! copy and once for each admitted event, and each of these is a synchronous disk commit, which
//! takes far longer than 1/65,536 ms. Hellos and reconnections only state or take over a value. A
//! clock which was at the ceiling is therefore below it again one millisecond later. The value
//! fits the existing `u64` until the year 6429, after which the ceiling stays at 2^63.
//!
//! **Ordinary clocks never meet it.** They count copies and start at zero. Even a computer whose
//! date is back at 1970 allows 2^35 of them, so a wrong date alone disturbs nobody. It matters
//! only after a member has raised the clocks of a group on purpose.
//!
//! **Differences between wall clocks.** Two honest devices can disagree about a value close to the
//! ceiling, for as long as their dates differ. Up to [`SLACK_MS`] above it a value is therefore
//! [`Reach::Soon`]: not taken over, but not an offence either, since it becomes acceptable by
//! waiting. Only what is beyond that is refused. The same margin holds for the own clock: it may
//! be that far above the ceiling after the date was set back, and is lowered if it is further.
//! Peers state their clocks on every connection, so a lowered clock is raised again as needed.
use std::time::{SystemTime, UNIX_EPOCH};

pub const TICK_BITS: u32 = 16;
/// Ten minutes: more than computers which set their time over the network ever differ, and little
/// enough that a clock which was raised beyond it is not worth waiting for.
pub const SLACK_MS: u64 = 10 * 60 * 1000;
/// Keeps every ceiling, also with the margin above it, in the lower half of the clock's range.
const MAX_UNIX_MS: u64 = (1 << 47) - 2 * SLACK_MS;

/// The highest clock which may be taken over at this time.
pub fn ceiling(unix_ms: u64) -> u64 {
    (unix_ms.min(MAX_UNIX_MS) + SLACK_MS) << TICK_BITS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// It may be taken over.
    Allowed,
    /// It may be taken over once this computer's time has gone on, in at most [`SLACK_MS`].
    Soon,
    /// Either the clock or this computer's date is wrong.
    Beyond,
}
pub fn reach(clock: u64, unix_ms: u64) -> Reach {
    let ceiling = ceiling(unix_ms);
    if clock <= ceiling {
        Reach::Allowed
    } else if clock - ceiling <= SLACK_MS << TICK_BITS {
        Reach::Soon
    } else {
        Reach::Beyond
    }
}

/// This computer's date and time, only for [`reach`]. Tests set it; none depends on the real one.
#[derive(Clone, Default)]
pub struct WallClock {
    #[cfg(test)]
    test: Option<std::sync::Arc<std::sync::atomic::AtomicI64>>,
}
impl WallClock {
    /// A date before 1970 counts as 1970.
    pub fn unix_ms(&self) -> u64 {
        #[cfg(test)]
        if let Some(offset) = &self.test {
            let offset = offset.load(std::sync::atomic::Ordering::Relaxed);
            return tests::boot_ms().saturating_add_signed(offset);
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            })
    }
    pub fn ceiling(&self) -> u64 {
        ceiling(self.unix_ms())
    }
    pub fn reach(&self, clock: u64) -> Reach {
        reach(clock, self.unix_ms())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freshness::{BootClock, SystemBootClock};
    use std::sync::atomic::{AtomicI64, Ordering};

    pub(super) fn boot_ms() -> u64 {
        SystemBootClock.now_ms().unwrap()
    }
    impl WallClock {
        /// Shows `unix_ms` now and goes on from there. Clones are the same clock.
        pub fn at(unix_ms: u64) -> Self {
            let clock = Self {
                test: Some(AtomicI64::new(0).into()),
            };
            clock.set(unix_ms);
            clock
        }
        pub fn set(&self, unix_ms: u64) {
            let offset = unix_ms as i64 - boot_ms() as i64;
            let shared = self.test.as_ref().expect("not a test clock");
            shared.store(offset, Ordering::Relaxed);
        }
    }

    const NOW: u64 = 1_800_000_000_000;
    const DAY: u64 = 24 * 60 * 60 * 1000;

    #[test]
    fn a_clock_is_judged_by_one_absolute_ceiling() {
        let top = ceiling(NOW);
        assert_eq!(top, (NOW + 600_000) * 65_536);
        assert_eq!(reach(0, NOW), Reach::Allowed);
        assert_eq!(reach(top, NOW), Reach::Allowed);
        assert_eq!(reach(top + 1, NOW), Reach::Soon);
        // One millisecond makes room for more ticks than a device can make in it.
        assert_eq!(reach(top + 65_536, NOW + 1), Reach::Allowed);
        assert_eq!(reach(top + 65_537, NOW + 1), Reach::Soon);
        let last = top + SLACK_MS * 65_536;
        assert_eq!(reach(last, NOW), Reach::Soon);
        assert_eq!(reach(last, NOW + SLACK_MS), Reach::Allowed);
        assert_eq!(reach(last + 1, NOW), Reach::Beyond);
        assert_eq!(reach(u64::MAX, NOW), Reach::Beyond);
    }
    /// The highest clock which a device with the right time takes over, seen by one whose time is
    /// wrong, and the reverse.
    #[test]
    fn wrong_dates_delay_or_refuse_only_clocks_near_the_ceiling() {
        for (wrong_by, seen) in [
            (60_000, Reach::Soon),
            (DAY, Reach::Beyond),
            (3650 * DAY, Reach::Beyond),
            // 1970.
            (NOW, Reach::Beyond),
        ] {
            assert_eq!(reach(ceiling(NOW), NOW - wrong_by), seen);
            assert_eq!(reach(ceiling(NOW), NOW + wrong_by), Reach::Allowed);
            assert_eq!(reach(ceiling(NOW + wrong_by), NOW), seen);
            // A clock which only counts copies is fine everywhere.
            assert_eq!(reach(1 << 35, NOW - wrong_by), Reach::Allowed);
        }
    }
    #[test]
    fn an_absurd_date_still_leaves_room_above_the_ceiling() {
        for unix_ms in [1 << 47, u64::MAX] {
            assert_eq!(reach(u64::MAX, unix_ms), Reach::Beyond);
            assert!(ceiling(unix_ms) + (SLACK_MS << TICK_BITS) <= 1 << 63);
        }
    }
}
