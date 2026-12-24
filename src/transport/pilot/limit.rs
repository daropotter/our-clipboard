//! How much others can make this device do.
//!
//! In memory only, and measured with the clock which the age of text is measured with, never with
//! the date.

/// Clocks which are written to the disk although nothing was copied for them, for all members together.
pub(super) const CLOCKS: Rate = Rate {
    burst: 5,
    every_ms: 500,
};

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
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_burst_passes_at_once_and_then_one_each_time_the_interval_has_passed() {
        for start in [0, 1, 1_000_000_007] {
            let mut allowance = Allowance::default();
            // Not more than one burst is saved up.
            for start in [start, start + 10_000_000] {
                let taken = (start..start + 2000).filter(|now| {
                    let has = allowance.has(CLOCKS, *now);
                    if has {
                        allowance.take(CLOCKS, *now);
                    }
                    has
                });
                let taken: Vec<_> = taken.map(|now| now - start).collect();
                assert_eq!(taken, [0, 1, 2, 3, 4, 500, 1000, 1500]);
            }
        }
    }
}
