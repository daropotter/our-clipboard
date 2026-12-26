//! How much one member can make this device do. Every event which is judged can cost a disk commit,
//! a clipboard write and a receipt. So each source has an allowance, whatever links its events
//! arrive on, and what is beyond it is put off and not refused: see [`Held`](super::source::Held).
//!
//! In memory only, and measured with the clock which the age of text is measured with, never with
//! the date. An allowance outlives connections and sessions, or a member could renew it by
//! connecting again.
use crate::events::SignedTextEvent;

/// Nobody copies five times in a row and then goes on faster than this. If something does, like a
/// program which copies on every key, the latest copy waits for half a second at most, and with a short
/// TTL for a quarter of it.
const EVENTS: Rate = Rate {
    burst: 5,
    every_ms: 500,
};
/// For large texts which are written to the clipboard, in addition. A sender which goes on gets two of
/// them through in 30 seconds.
const LARGE_BURST: u64 = 2;
pub(super) const LARGE_EVERY_MS: u64 = 15_000;
/// The same where the source cannot be told that its text waits. Well below the lifetime of a clock
/// sample, since the source may get no clock reply through meanwhile.
pub(super) const LARGE_UNANSWERED_EVERY_MS: u64 = 5_000;
/// Text of more than this many bytes is large.
const LARGE_TEXT_BYTES: usize = 1_000_000;
/// Clocks which are written to the disk although nothing was copied for them, for all members together.
pub(super) const CLOCKS: Rate = Rate {
    burst: 5,
    every_ms: 500,
};
/// Receipts of one member about the events of one other one, which this device passes on. Twice: once
/// for those which it brings itself, and once for those which come through others, who could use it up
/// with older ones. The source
/// matters as well, or it could use up with its own events what the receiver has left for others. An
/// honest receiver judges two events of a source each second and seldom says more than two things about one.
pub(super) const RECEIPTS: Rate = Rate {
    burst: 16,
    every_ms: 250,
};
/// Only who is over the limit for so long is worth a word to the user.
const REPORT_AFTER_MS: u64 = 10_000;
/// Being within the limit for so long is a pause.
const PAUSE_MS: u64 = 2_000;
/// It is reported again only after such a long pause.
const REPORT_AGAIN_AFTER_MS: u64 = 60_000;

/// A number of actions at once, and then one more each time this many milliseconds have passed.
#[derive(Clone, Copy)]
pub(super) struct Rate {
    burst: u64,
    every_ms: u64,
}
/// What is left of a [`Rate`], as the time at which all of it is there again.
#[derive(Clone, Copy, Default)]
pub(super) struct Allowance {
    full_at: u64,
}
impl Allowance {
    /// From when on there is one left.
    fn next(self, rate: Rate) -> u64 {
        self.full_at
            .saturating_sub((rate.burst - 1) * rate.every_ms)
    }
    pub fn has(self, rate: Rate, now: u64) -> bool {
        self.next(rate) <= now
    }
    pub fn take(&mut self, rate: Rate, now: u64) {
        self.full_at = self.full_at.max(now).saturating_add(rate.every_ms);
    }
}
/// What one source has used, and for how long it has wanted more.
#[derive(Default)]
pub(super) struct Limits {
    events: Allowance,
    large: Allowance,
    /// The same for those which this device passes on without having been held up by `large`.
    passed: Allowance,
    /// Since when it is over the limit without a pause, and when it was the last time.
    over: Option<(u64, u64)>,
    reported: bool,
}
impl Limits {
    /// `ttl` is that of this session. The last one of a few events may not wait for so long that it
    /// expires here instead of being applied late.
    fn events(ttl: u32) -> Rate {
        Rate {
            every_ms: EVENTS.every_ms.min(u64::from(ttl) / 4),
            ..EVENTS
        }
    }
    /// None if this limit does not hold for the event.
    fn large(text_bytes: usize, ttl: u32, every_ms: Option<u64>) -> Option<Rate> {
        let every_ms = every_ms.filter(|_| text_bytes > LARGE_TEXT_BYTES)?;
        Some(Rate {
            burst: LARGE_BURST,
            every_ms: every_ms.min(u64::from(ttl) / 2),
        })
    }
    /// From when on this event may be judged. `large` is the interval for large texts, if that limit
    /// holds for this event.
    pub fn next(&self, event: &SignedTextEvent, ttl: u32, large: Option<u64>) -> u64 {
        self.next_for(event.text_bytes(), ttl, large)
    }
    /// The same for an event which is not here yet and has a text of this length.
    pub fn next_for(&self, text_bytes: usize, ttl: u32, large: Option<u64>) -> u64 {
        let large = Self::large(text_bytes, ttl, large).map_or(0, |rate| self.large.next(rate));
        self.events.next(Self::events(ttl)).max(large)
    }
    /// Whether a text of this length which was judged while Idle may be passed on now. An Idle device takes
    /// large ones as fast as all others, since nobody waits for its clipboard. Without this, a member could
    /// make it send far more than one which is in use.
    pub fn may_pass_on(&self, text_bytes: usize, ttl: u32, now: u64) -> bool {
        let rate = Self::large(text_bytes, ttl, Some(LARGE_EVERY_MS));
        rate.is_none_or(|rate| self.passed.has(rate, now))
    }
    /// It was.
    pub fn passed_on(&mut self, text_bytes: usize, ttl: u32, now: u64) {
        if let Some(rate) = Self::large(text_bytes, ttl, Some(LARGE_EVERY_MS)) {
            self.passed.take(rate, now);
        }
    }
    /// It was judged.
    pub fn take(&mut self, event: &SignedTextEvent, ttl: u32, large: Option<u64>, now: u64) {
        self.take_unseen(ttl, now);
        if let Some(rate) = Self::large(event.text_bytes(), ttl, large) {
            self.large.take(rate, now);
        }
    }
    /// The source is told what became of an event which was never here. That costs a receipt as well.
    pub fn take_unseen(&mut self, ttl: u32, now: u64) {
        self.events.take(Self::events(ttl), now);
    }
    /// An event was put off. True if this goes on for so long that the user should hear of it, once
    /// until there was a long pause.
    pub fn exceeded(&mut self, now: u64) -> bool {
        let pause = self.over.map(|(_, last)| now.saturating_sub(last));
        let since = match self.over {
            Some((since, _)) if pause <= Some(PAUSE_MS) => since,
            _ => now,
        };
        if pause.is_none_or(|pause| pause >= REPORT_AGAIN_AFTER_MS) {
            self.reported = false;
        }
        self.over = Some((since, now));
        now.saturating_sub(since) >= REPORT_AFTER_MS && !std::mem::replace(&mut self.reported, true)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        events::{EventContext, SessionId},
        identity::DeviceIdentity,
    };
    /// The TTL and the interval for large texts.
    type How = (u32, Option<u64>);
    const USUAL: How = (30_000, Some(LARGE_EVERY_MS));
    fn text(bytes: usize) -> SignedTextEvent {
        let context = EventContext {
            group: [0; 32],
            membership: [0; 32],
            session: SessionId([0; 16]),
            sequence: 1,
            lamport: 1,
            created_unix_ms: 0,
            created_boot_ms: 1,
            ttl_ms: 30_000,
        };
        let identity = DeviceIdentity::from_test_seed(1);
        SignedTextEvent::sign(context, &"x".repeat(bytes), &identity).unwrap()
    }
    /// When events are judged which arrive all the time from `start` on.
    fn judged(
        limits: &mut Limits,
        event: &SignedTextEvent,
        (ttl, large): How,
        start: u64,
    ) -> Vec<u64> {
        let mut judged = Vec::new();
        for now in start..=start + 60_000 {
            if limits.next(event, ttl, large) <= now {
                limits.take(event, ttl, large, now);
                judged.push(now - start);
            }
        }
        judged
    }
    #[test]
    fn a_burst_passes_at_once_and_then_two_events_each_second() {
        for start in [0, 1, 1_000_000_007] {
            let mut limits = Limits::default();
            let times = judged(&mut limits, &text(1), USUAL, start);
            assert_eq!(times[..8], [0, 1, 2, 3, 4, 500, 1000, 1500]);
            assert_eq!(times.len(), 4 + 121);
            // Not more than one burst is saved up.
            let later = start + 10_000_000;
            let again = judged(&mut limits, &text(1), USUAL, later);
            assert_eq!(again, times);
        }
        // A last copy which is still young enough when it arrives has to be so when its turn comes.
        let times = judged(&mut Limits::default(), &text(1), (1000, None), 7);
        assert_eq!(times[..7], [0, 1, 2, 3, 4, 250, 500]);
        // Part of it is back after a part of the time.
        let (mut limits, event) = (Limits::default(), text(1));
        (0..5).for_each(|_| limits.take(&event, USUAL.0, USUAL.1, 100));
        assert_eq!(limits.next(&event, USUAL.0, USUAL.1), 600);
        let left = |limits: &Limits, now| {
            let mut allowance = limits.events;
            let mut left = 0;
            while allowance.has(EVENTS, now) {
                allowance.take(EVENTS, now);
                left += 1;
            }
            left
        };
        let refilled = [599, 600, 1099, 1100, 2099, 2600, u64::MAX / 2];
        assert_eq!(
            refilled.map(|now| left(&limits, now)),
            [0, 1, 1, 2, 3, 5, 5]
        );
    }
    #[test]
    fn large_texts_have_a_limit_of_their_own_and_count_for_the_other_one() {
        let (large, small) = (text(LARGE_TEXT_BYTES + 1), text(LARGE_TEXT_BYTES));
        let mut limits = Limits::default();
        let times = judged(&mut limits, &large, USUAL, 7);
        assert_eq!(times, [0, 1, 15_000, 30_000, 45_000, 60_000]);
        // Small ones pass meanwhile.
        let now = 7 + 60_000;
        assert!(
            limits.next(&large, USUAL.0, USUAL.1) > now
                && limits.next(&small, USUAL.0, USUAL.1) <= now
        );
        // With a short TTL as well a large one never waits for longer than half of it.
        let times = judged(&mut Limits::default(), &large, (4000, USUAL.1), 7);
        assert_eq!(times[..6], [0, 1, 2000, 4000, 6000, 8000]);
        let unanswered = (USUAL.0, Some(LARGE_UNANSWERED_EVERY_MS));
        let times = judged(&mut Limits::default(), &large, unanswered, 7);
        assert_eq!(times[..5], [0, 1, 5000, 10_000, 15_000]);
        // For a pair they are like all others.
        let times = judged(&mut Limits::default(), &large, (USUAL.0, None), 7);
        assert_eq!(times, judged(&mut Limits::default(), &small, USUAL, 7));
        let mut limits = Limits::default();
        (0..5).for_each(|_| limits.take(&small, USUAL.0, USUAL.1, 0));
        assert_eq!(limits.next(&large, USUAL.0, USUAL.1), 500);
        (0..2).for_each(|_| limits.take(&large, USUAL.0, USUAL.1, 10_000));
        assert_eq!(limits.next(&large, USUAL.0, USUAL.1), 25_000);
    }
    #[test]
    fn only_a_lasting_excess_is_reported_and_only_once() {
        let mut limits = Limits::default();
        let mut reported = Vec::new();
        let mut over = |from: u64, to: u64, step| {
            for now in (from..to).step_by(step) {
                if limits.exceeded(now) {
                    reported.push(now);
                }
            }
        };
        // Fast copying for some seconds, again and again.
        for start in [5_000, 20_000, 35_000] {
            over(start, start + 9_000, 100);
        }
        over(100_000, 200_000, 1_000);
        // It stops for a moment, for a while and for long.
        over(203_000, 220_000, 1_000);
        over(278_000, 300_000, 1_000);
        over(360_000, 380_000, 10);
        assert_eq!(reported, [110_000, 370_000]);
    }
}
