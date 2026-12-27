use super::ClockError;
pub trait BootClock {
    fn now_ms(&self) -> Result<u64, ClockError>;
}
#[derive(Default, Clone, Copy)]
pub struct SystemBootClock;
impl BootClock for SystemBootClock {
    fn now_ms(&self) -> Result<u64, ClockError> {
        #[cfg(target_os = "linux")]
        {
            let time = rustix::time::clock_gettime_dynamic(rustix::time::DynamicClockId::Boottime)
                .map_err(|_| ClockError::Unavailable)?;
            let seconds = u64::try_from(time.tv_sec).map_err(|_| ClockError::Unavailable)?;
            let nanos = u64::try_from(time.tv_nsec).map_err(|_| ClockError::Unavailable)?;
            seconds
                .checked_mul(1000)
                .and_then(|s| s.checked_add(nanos / 1_000_000))
                .ok_or(ClockError::Unavailable)
        }
        #[cfg(target_os = "windows")]
        {
            let mut ticks = 0_u64;
            // Valid writable u64; this Windows 10+ counter includes sleep/hibernate.
            unsafe {
                windows_sys::Win32::System::WindowsProgramming::QueryInterruptTimePrecise(
                    &mut ticks,
                );
            }
            Ok(ticks / 10_000)
        }
        #[cfg(target_os = "macos")]
        {
            let mut scale = mach2::mach_time::mach_timebase_info_data_t { numer: 0, denom: 0 };
            // Both calls are provided by libSystem. The output pointer is valid.
            if unsafe { mach2::mach_time::mach_timebase_info(&mut scale) } != 0 || scale.denom == 0
            {
                return Err(ClockError::Unavailable);
            }
            let ticks = unsafe { mach2::mach_time::mach_continuous_time() };
            u64::try_from(
                u128::from(ticks) * u128::from(scale.numer) / u128::from(scale.denom) / 1_000_000,
            )
            .map_err(|_| ClockError::Unavailable)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        Err(ClockError::Unavailable)
    }
}
/// What a session measures the age of text with: the clock of this computer. A test can give its
/// scenario another one.
#[derive(Default, Clone, Copy)]
pub struct SessionClock;
impl BootClock for SessionClock {
    fn now_ms(&self) -> Result<u64, ClockError> {
        #[cfg(test)]
        if let Some(now) = scenario::now_ms() {
            return Ok(now);
        }
        SystemBootClock.now_ms()
    }
}
/// Time in a test with real sessions or stores, shared by all of its devices.
///
/// It goes on like the clock of this computer, but stands still while one of them writes its
/// admission state. A synchronous commit takes a few milliseconds or, on a busy disk, several
/// seconds, which would otherwise use up the TTL of a text or make a repetition due between any
/// two steps. All devices see the same clock, so what they measure of each other stays true.
/// A test without other threads can also decide alone how much time passes: see [`by_hand`].
#[cfg(test)]
pub(crate) mod scenario {
    use super::{BootClock, SystemBootClock};
    use std::{
        cell::RefCell,
        sync::{
            Arc, Mutex, MutexGuard,
            atomic::{AtomicU64, Ordering},
        },
        time::Duration,
    };
    fn real_ms() -> u64 {
        SystemBootClock.now_ms().unwrap()
    }
    #[derive(Default)]
    struct Time {
        /// Added to the clock of this computer.
        offset_ms: i64,
        holds: usize,
        /// What the clock shows while there are any holds.
        shown_ms: u64,
        by_hand: bool,
    }
    impl Time {
        fn now_ms(&self) -> u64 {
            match self.holds {
                0 => real_ms().saturating_add_signed(self.offset_ms),
                _ => self.shown_ms,
            }
        }
    }
    #[derive(Clone, Default)]
    pub(crate) struct Clock(Arc<Mutex<Time>>);
    thread_local! {
        static CLOCK: RefCell<Option<Clock>> = const { RefCell::new(None) };
        static WRITES: Arc<AtomicU64> = Arc::default();
    }
    impl Clock {
        fn time(&self) -> MutexGuard<'_, Time> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
        /// Use this clock on the current thread as well.
        pub(crate) fn enter(self) {
            CLOCK.set(Some(self));
        }
        fn hold(self) -> Hold {
            let mut time = self.time();
            time.shown_ms = time.now_ms();
            time.holds += 1;
            drop(time);
            Hold(self)
        }
    }
    /// The clock stands still as long as this exists.
    pub(crate) struct Hold(Clock);
    impl Drop for Hold {
        fn drop(&mut self) {
            let mut time = self.0.time();
            time.holds -= 1;
            if time.holds == 0 {
                time.offset_ms = time.shown_ms as i64 - real_ms() as i64;
                time.by_hand = false;
            }
        }
    }
    /// The clock of the scenario on this thread, which has one from now on.
    pub(crate) fn clock() -> Clock {
        CLOCK.with_borrow_mut(|clock| clock.get_or_insert_default().clone())
    }
    pub(super) fn now_ms() -> Option<u64> {
        CLOCK.with_borrow(|clock| clock.as_ref().map(|clock| clock.time().now_ms()))
    }
    /// Held while state is written on this thread.
    pub(crate) fn writing() -> Option<Hold> {
        WRITES.with(|writes| writes.fetch_add(1, Ordering::Relaxed));
        CLOCK.with_borrow(Option::clone).map(Clock::hold)
    }
    /// How often this thread has written state. Goes on counting.
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn count_writes() -> Arc<AtomicU64> {
        WRITES.with(Arc::clone)
    }
    /// From now on time passes only in [`pass`].
    pub(crate) fn by_hand() -> Hold {
        let hold = clock().hold();
        hold.0.time().by_hand = true;
        hold
    }
    /// Let this much time pass in the scenario.
    pub(crate) fn pass(duration_ms: u64) {
        let clock = clock();
        let until = clock.time().now_ms() + duration_ms;
        loop {
            let mut time = clock.time();
            if time.by_hand {
                time.shown_ms = until;
            }
            let left = until.saturating_sub(time.now_ms());
            drop(time);
            if left == 0 {
                return;
            }
            // It takes longer if something is written meanwhile.
            std::thread::sleep(Duration::from_millis(left));
        }
    }
    #[test]
    fn time_stands_still_for_all_devices_while_one_writes() {
        let clock = clock();
        let (real_before, before) = (real_ms(), now_ms().unwrap());
        let first = writing().unwrap();
        let held = now_ms().unwrap();
        // Begins during the first one and ends after it.
        let (second, ended) = std::thread::spawn(move || {
            clock.enter();
            (writing().unwrap(), now_ms().unwrap())
        })
        .join()
        .unwrap();
        assert_eq!(ended, held);
        std::thread::sleep(Duration::from_millis(30));
        drop(first);
        assert_eq!(now_ms(), Some(held));
        drop(second);
        // It goes on from there, without the time in between.
        let now = now_ms().unwrap();
        assert!(now >= held && now - before + 30 <= real_ms() - real_before + 1);
        pass(30);
        assert!(now_ms().unwrap() >= now + 30);
    }
    #[test]
    fn time_by_hand_passes_only_as_told() {
        let hold = by_hand();
        let now = now_ms().unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(now_ms(), Some(now));
        pass(100_000);
        drop(writing());
        assert_eq!(now_ms(), Some(now + 100_000));
        drop(hold);
        assert!(now_ms().unwrap() >= now + 100_000);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_suspend_aware_clock_is_available_and_nondecreasing() {
        let before = SystemBootClock.now_ms().unwrap();
        let after = SystemBootClock.now_ms().unwrap();
        assert!(after >= before);
        // Actual suspend/resume requires a dedicated VM/desktop environment.
    }
}
