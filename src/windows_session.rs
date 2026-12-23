//! Conservative caller-session gate. The policy knows no Win32 types, so its
//! tests run on every system; the Terminal Services reader exists only on Windows.
#[cfg(windows)]
mod native;
pub(crate) use crate::session_watch::State;
use crate::session_watch::{Reason, Snapshot};
#[cfg(windows)]
pub(crate) use native::awake_ms;

/// `WTS_CONNECTSTATE_CLASS::WTSActive`.
const CONNECT_ACTIVE: i32 = 0;
/// `SessionFlags`. Compared exactly: the unknown value has every bit set.
const LOCKED: i32 = 0;
const UNLOCKED: i32 = 1;
/// `WTSClientProtocolType` of the physical console; anything else is remote.
const CONSOLE: u16 = 0;
/// Difference between the two interrupt clocks which counts as a suspend.
const SUSPEND_MS: u64 = 100;
/// Windows may report "unlocked" for a moment after waking, before it applies
/// the lock. An untested guess, to be tuned on hardware.
const RESUME_HOLD_MS: u64 = 2000;

/// The non-identifying fields of one `WTSSessionInfoEx` read.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Session {
    id: u32,
    connect_state: i32,
    flags: i32,
}

/// Session information on both sides of the protocol read.
#[derive(Clone, Copy)]
struct Observation {
    process_before: u32,
    before: Session,
    protocol: u16,
    after: Session,
    process_after: u32,
}

#[derive(Default)]
struct Policy {
    binding: Option<u32>,
}
impl Policy {
    fn judge(&mut self, sample: Option<Observation>) -> Result<State, Reason> {
        let Some(sample) = sample else {
            return Err(Reason::QueryFailed);
        };
        let session = sample.after;
        if sample.before != session
            || sample.process_before != session.id
            || sample.process_after != session.id
            // Session 0 is the services session; no person works in it.
            || session.id == 0
            || !matches!(session.flags, LOCKED | UNLOCKED)
        {
            return Err(Reason::Unverified);
        }
        // The first verified session is pinned and never replaced.
        if *self.binding.get_or_insert(session.id) != session.id {
            return Err(Reason::BindingLost);
        }
        Ok(
            if session.flags == UNLOCKED
                && session.connect_state == CONNECT_ACTIVE
                && sample.protocol == CONSOLE
            {
                State::Active
            } else {
                State::Idle
            },
        )
    }
}

/// Detects a suspend from a clock which includes it and one which does not.
#[derive(Default)]
struct Resume {
    last: Option<(u64, u64)>,
    until: u64,
}
impl Resume {
    fn holding(&mut self, boot_ms: u64, awake_ms: u64) -> bool {
        if let Some((boot, awake)) = self.last.replace((boot_ms, awake_ms)) {
            let asleep = boot_ms
                .saturating_sub(boot)
                .saturating_sub(awake_ms.saturating_sub(awake));
            if asleep > SUSPEND_MS {
                self.until = boot_ms.saturating_add(RESUME_HOLD_MS);
            }
        }
        boot_ms < self.until
    }
}

#[derive(Default)]
struct Gate {
    policy: Policy,
    resume: Resume,
    snapshot: Snapshot,
}
impl Gate {
    /// `clocks` are (suspend-inclusive, suspend-exclusive), read BEFORE the
    /// native calls; `now` is the suspend-inclusive time after them.
    fn record(
        &mut self,
        clocks: Option<(u64, u64)>,
        sample: Option<Observation>,
        now: Option<u64>,
    ) {
        let judged = self.policy.judge(sample);
        let (Some((at, awake)), Some(now)) = (clocks, now) else {
            self.snapshot = Snapshot::default();
            self.snapshot.failure = Some(Reason::QueryFailed);
            return;
        };
        let held = self.resume.holding(at, awake);
        // While held, Active stays unconfirmed. Idle is never delayed.
        let observed = judged.map(|state| match state {
            State::Active if held => State::Unknown,
            state => state,
        });
        self.snapshot.record(observed.ok().map(|s| (s, at)), now);
        self.snapshot.failure = match observed {
            Err(reason) => Some(reason),
            Ok(_) => self.snapshot.sample.is_none().then_some(Reason::Stale),
        };
    }
}

#[cfg(windows)]
pub(crate) use monitor::{Monitor, probe};
#[cfg(windows)]
mod monitor {
    use super::{Gate, State, native};
    use crate::{
        freshness::{BootClock, SystemBootClock},
        session_watch::{Observed, Reason, SAMPLE_MS},
    };
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    /// Samples on its own thread: a stalled native call only lets the cache expire.
    pub(crate) struct Monitor {
        gate: Arc<Mutex<Gate>>,
        stop: Arc<AtomicBool>,
    }
    impl Monitor {
        pub fn new() -> Self {
            let gate = Arc::new(Mutex::new(Gate::default()));
            let stop = Arc::new(AtomicBool::new(false));
            let (output, done) = (gate.clone(), stop.clone());
            thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    let clocks = SystemBootClock.now_ms().ok().zip(native::awake_ms());
                    let sample = native::read();
                    if let Ok(mut gate) = output.lock() {
                        gate.record(clocks, sample, SystemBootClock.now_ms().ok());
                    }
                    thread::sleep(Duration::from_millis(SAMPLE_MS));
                }
            });
            Self { gate, stop }
        }
        pub(crate) fn observe(&self) -> Observed {
            let unknown = Observed::unknown(Reason::QueryFailed);
            let Ok(now) = SystemBootClock.now_ms() else {
                return unknown;
            };
            self.gate
                .lock()
                .map(|gate| gate.snapshot.observed(now))
                .unwrap_or(unknown)
        }
    }
    impl Drop for Monitor {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    /// One-shot diagnostic through the same confirmed cache as `--watch`.
    pub(crate) fn probe() -> State {
        let monitor = Monitor::new();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let state = monitor.observe().state;
            if state != State::Unknown || Instant::now() >= deadline {
                return state;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_watch::Observed;

    fn observation(flags: i32) -> Observation {
        let session = Session {
            id: 2,
            connect_state: CONNECT_ACTIVE,
            flags,
        };
        Observation {
            process_before: 2,
            before: session,
            protocol: CONSOLE,
            after: session,
            process_after: 2,
        }
    }
    fn judge(sample: Observation) -> Result<State, Reason> {
        Policy::default().judge(Some(sample))
    }
    /// The same session fact on both sides of the protocol read.
    fn both(change: impl Fn(&mut Session)) -> Observation {
        let mut sample = observation(UNLOCKED);
        change(&mut sample.before);
        change(&mut sample.after);
        sample
    }

    #[test]
    fn only_an_unlocked_active_console_session_is_active() {
        assert_eq!(judge(observation(UNLOCKED)), Ok(State::Active));
        assert_eq!(judge(observation(LOCKED)), Ok(State::Idle));
        // Connected, disconnected, idle and any state Windows may add later.
        for state in (1..=9).chain([-1, 100]) {
            let sample = both(|s| s.connect_state = state);
            assert_eq!(judge(sample), Ok(State::Idle), "{state}");
        }
        // ICA, RDP and anything unrecognised.
        for protocol in [1, 2, 3, u16::MAX] {
            let mut sample = observation(UNLOCKED);
            sample.protocol = protocol;
            assert_eq!(judge(sample), Ok(State::Idle), "{protocol}");
        }
    }
    #[test]
    fn failed_unknown_foreign_and_racing_reads_are_never_active() {
        assert_eq!(Policy::default().judge(None), Err(Reason::QueryFailed));
        // -1 is WTS_SESSIONSTATE_UNKNOWN; a bit test would call it unlocked.
        for flags in [-1, 2, 3, i32::MIN] {
            assert_eq!(judge(observation(flags)), Err(Reason::Unverified));
        }
        assert_eq!(judge(both(|s| s.id = 3)), Err(Reason::Unverified));
        let mut services = both(|s| s.id = 0);
        services.process_before = 0;
        services.process_after = 0;
        assert_eq!(judge(services), Err(Reason::Unverified));
        // Either read or either process query disagreeing with the rest.
        for field in 0..4 {
            let mut sample = observation(UNLOCKED);
            *match field {
                0 => &mut sample.before.id,
                1 => &mut sample.after.id,
                2 => &mut sample.process_before,
                _ => &mut sample.process_after,
            } = 3;
            assert_eq!(judge(sample), Err(Reason::Unverified), "{field}");
        }
        for (flags, state) in [(LOCKED, CONNECT_ACTIVE), (UNLOCKED, 4)] {
            let mut sample = observation(UNLOCKED);
            sample.before.flags = flags;
            sample.before.connect_state = state;
            assert_eq!(judge(sample), Err(Reason::Unverified));
        }
    }
    #[test]
    fn another_session_after_the_pinned_one_is_binding_loss() {
        let mut policy = Policy::default();
        assert_eq!(
            policy.judge(Some(observation(LOCKED))),
            Ok(State::Idle),
            "a start while locked binds and stays Idle"
        );
        let mut moved = both(|s| s.id = 3);
        moved.process_before = 3;
        moved.process_after = 3;
        assert_eq!(policy.judge(Some(moved)), Err(Reason::BindingLost));
        assert_eq!(policy.judge(Some(observation(UNLOCKED))), Ok(State::Active));
    }

    /// Records one sample taken and completed at `at` on a machine never asleep.
    fn feed(gate: &mut Gate, at: u64, flags: i32) -> Observed {
        gate.record(Some((at, at)), Some(observation(flags)), Some(at));
        gate.snapshot.observed(at)
    }
    #[test]
    fn active_needs_two_samples_and_every_interruption_starts_again() {
        let mut gate = Gate::default();
        assert_eq!(
            gate.snapshot.observed(0),
            Observed::unknown(Reason::Starting)
        );
        let confirming = Observed::unknown(Reason::Confirming);
        assert_eq!(feed(&mut gate, 100, UNLOCKED), confirming);
        assert_eq!(feed(&mut gate, 174, UNLOCKED), confirming);
        assert_eq!(
            feed(&mut gate, 175, UNLOCKED),
            Observed::known(State::Active)
        );
        assert_eq!(gate.snapshot.state(475), State::Active);
        assert_eq!(
            gate.snapshot.observed(476),
            Observed::unknown(Reason::Stale)
        );
        assert_eq!(feed(&mut gate, 200, LOCKED), Observed::known(State::Idle));
        assert_eq!(feed(&mut gate, 275, UNLOCKED), confirming);
        assert_eq!(
            feed(&mut gate, 350, UNLOCKED),
            Observed::known(State::Active)
        );
        gate.record(Some((425, 425)), None, Some(425));
        assert_eq!(
            gate.snapshot.observed(425),
            Observed::unknown(Reason::QueryFailed)
        );
        assert_eq!(feed(&mut gate, 500, UNLOCKED), confirming);
    }
    #[test]
    fn a_missing_clock_or_a_late_query_never_keeps_active() {
        for (clocks, now) in [(None, Some(250)), (Some((250, 250)), None)] {
            let mut gate = Gate::default();
            feed(&mut gate, 100, UNLOCKED);
            feed(&mut gate, 175, UNLOCKED);
            gate.record(clocks, Some(observation(UNLOCKED)), now);
            assert_eq!(
                gate.snapshot.observed(250),
                Observed::unknown(Reason::QueryFailed)
            );
        }
        let mut gate = Gate::default();
        feed(&mut gate, 100, UNLOCKED);
        feed(&mut gate, 175, UNLOCKED);
        gate.record(Some((250, 250)), Some(observation(UNLOCKED)), Some(600));
        assert_eq!(gate.snapshot.state(600), State::Unknown);
    }
    #[test]
    fn active_is_withheld_after_a_suspend_but_idle_is_not() {
        let mut gate = Gate::default();
        feed(&mut gate, 100, UNLOCKED);
        feed(&mut gate, 175, UNLOCKED);
        // Ten seconds asleep between two samples.
        let mut sample = |boot: u64, flags| {
            gate.record(
                Some((boot, boot - 10_000)),
                Some(observation(flags)),
                Some(boot),
            );
            gate.snapshot.state(boot)
        };
        for boot in (10_250..12_250).step_by(75) {
            assert_eq!(sample(boot, UNLOCKED), State::Unknown, "{boot}");
        }
        assert_eq!(sample(12_300, LOCKED), State::Idle);
        assert_eq!(sample(12_375, UNLOCKED), State::Unknown);
        assert_eq!(sample(12_450, UNLOCKED), State::Active);
    }
    #[test]
    fn clock_jitter_and_stalls_are_not_a_suspend() {
        let mut resume = Resume::default();
        assert!(!resume.holding(1000, 500));
        assert!(!resume.holding(1175, 575)); // exactly the tolerance
        assert!(!resume.holding(9000, 8400)); // a stall: both clocks advanced
        assert!(!resume.holding(9075, 8490));
        assert!(resume.holding(9300, 8490));
        assert!(resume.holding(11_299, 10_489));
        assert!(!resume.holding(11_300, 10_490));
    }
}
