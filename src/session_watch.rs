//! Bounded, content-free observation of one long-lived session gate.
//! Gating stays in the platform monitors; this module only reports what they say.
use std::{io::Write, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Active,
    Idle,
    Unknown,
}

/// Why a gate reports Unknown. A fixed set: never carries backend text or identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum Reason {
    Starting,
    Confirming,
    Stale,
    SourceUnavailable,
    QueryFailed,
    Unverified,
    BindingLost,
}

impl Reason {
    fn name(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Confirming => "confirming",
            Self::Stale => "stale",
            Self::SourceUnavailable => "source_unavailable",
            Self::QueryFailed => "query_failed",
            Self::Unverified => "unverified",
            Self::BindingLost => "binding_lost",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Observed {
    pub state: State,
    /// Present only with `State::Unknown`.
    pub reason: Option<Reason>,
}

impl Observed {
    pub(crate) fn known(state: State) -> Self {
        Self {
            state,
            reason: None,
        }
    }
    pub(crate) fn unknown(reason: Reason) -> Self {
        Self {
            state: State::Unknown,
            reason: Some(reason),
        }
    }
}

/// Sampling of the polled gates (logind, Windows): interval, cache lifetime and
/// the time between the two samples that confirm Active.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const SAMPLE_MS: u64 = 75;
#[cfg(any(target_os = "linux", windows, test))]
const MAX_AGE_MS: u64 = 300;
#[cfg(any(target_os = "linux", windows, test))]
const ACTIVE_CONFIRM_MS: u64 = SAMPLE_MS;

/// Confirmed, expiring cache of one gate. Idle is immediate; Active is not.
#[cfg(any(target_os = "linux", windows, test))]
#[derive(Default)]
pub(crate) struct Snapshot {
    pub(crate) sample: Option<(State, u64)>,
    active_since: Option<u64>,
    /// Diagnostic only: why there is no sample. Never affects gating.
    pub(crate) failure: Option<Reason>,
}
#[cfg(any(target_os = "linux", windows, test))]
impl Snapshot {
    pub(crate) fn record(&mut self, observation: Option<(State, u64)>, now: u64) {
        // The old cache must still be fresh when the new query completes. A
        // slow query cannot bridge a stale interval using its earlier start time.
        if self
            .sample
            .is_none_or(|(_, at)| now < at || now - at > MAX_AGE_MS)
        {
            self.active_since = None;
        }
        let Some((observed, at)) = observation.filter(|(_, at)| {
            now >= *at
                && now - *at <= MAX_AGE_MS
                && self.sample.is_none_or(|(_, previous)| *at >= previous)
        }) else {
            *self = Self::default();
            return;
        };
        let reported = if observed == State::Active {
            let since = *self.active_since.get_or_insert(at);
            if at.saturating_sub(since) >= ACTIVE_CONFIRM_MS {
                State::Active
            } else {
                State::Unknown
            }
        } else {
            self.active_since = None;
            observed
        };
        self.sample = Some((reported, at));
    }
    pub(crate) fn state(&self, now: u64) -> State {
        match self.sample {
            Some((state, at)) if now >= at && now - at <= MAX_AGE_MS => state,
            _ => State::Unknown,
        }
    }
    pub(crate) fn observed(&self, now: u64) -> Observed {
        match (self.state(now), self.sample) {
            // A fresh Unknown sample only comes from Active awaiting confirmation.
            (State::Unknown, Some((_, at))) if now >= at && now - at <= MAX_AGE_MS => {
                Observed::unknown(Reason::Confirming)
            }
            (State::Unknown, Some(_)) => Observed::unknown(Reason::Stale),
            (State::Unknown, None) => Observed::unknown(self.failure.unwrap_or(Reason::Starting)),
            (state, _) => Observed::known(state),
        }
    }
}

pub(crate) const MAX_SECONDS: u64 = 3600;
const POLL_MS: u64 = 25;
/// Same startup budget as the point-in-time `doctor --session`.
const SETTLE_MS: u64 = 1000;
/// Far above the poll interval and the gates' cache age.
const GAP_MS: u64 = 1000;

#[derive(Clone, Copy)]
pub(crate) struct Moment {
    /// Suspend-aware monotonic time.
    pub boot_ms: u64,
    /// Monotonic time which stops while the machine is suspended.
    pub running_ms: u64,
    /// Unix time, for correlating with the person's notes only.
    pub wall_ms: u64,
}

pub(crate) trait Environment {
    fn now(&mut self) -> Option<Moment>;
    fn observe(&mut self) -> Observed;
    fn sleep(&mut self, duration: Duration);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The session never became usable; same outcome as `doctor --session`.
    Unavailable,
    Clock,
    Output,
}

#[derive(Clone, Copy)]
enum Line {
    State(Observed),
    Gap { gap_ms: u64, suspended_ms: u64 },
    Ended,
}

pub(crate) fn run(
    environment: &mut impl Environment,
    seconds: u64,
    json: bool,
    output: &mut impl Write,
) -> Result<(), Failure> {
    let duration = seconds.min(MAX_SECONDS) * 1000;
    let start = environment.now().ok_or(Failure::Clock)?;
    let mut previous = start;
    let mut settled = false;
    let mut last: Option<Observed> = None;
    loop {
        let now = environment.now().ok_or(Failure::Clock)?;
        let observed = environment.observe();
        let elapsed = now
            .boot_ms
            .checked_sub(start.boot_ms)
            .ok_or(Failure::Clock)?;
        let step = now.boot_ms.saturating_sub(previous.boot_ms);
        let running = now.running_ms.saturating_sub(previous.running_ms);
        previous = now;
        if !settled {
            if observed.state == State::Unknown {
                if elapsed >= SETTLE_MS.min(duration) {
                    return Err(Failure::Unavailable);
                }
                environment.sleep(Duration::from_millis(POLL_MS));
                continue;
            }
            settled = true;
        } else if step > GAP_MS {
            let gap = Line::Gap {
                gap_ms: step,
                suspended_ms: step.saturating_sub(running),
            };
            write(output, json, elapsed, now.wall_ms, gap)?;
            // Report the current state again: nothing is known about the gap.
            last = None;
        }
        if elapsed >= duration {
            return write(output, json, elapsed, now.wall_ms, Line::Ended);
        }
        // Waiting for a second Active sample is only news when Active is interrupted.
        let confirming = observed.reason == Some(Reason::Confirming)
            && last.is_some_and(|last| last.state != State::Active);
        if !confirming && last != Some(observed) {
            write(output, json, elapsed, now.wall_ms, Line::State(observed))?;
            last = Some(observed);
        }
        environment.sleep(Duration::from_millis(POLL_MS.min(duration - elapsed)));
    }
}

fn write(
    output: &mut impl Write,
    json: bool,
    elapsed_ms: u64,
    wall_ms: u64,
    line: Line,
) -> Result<(), Failure> {
    let time = utc(wall_ms);
    // Every interpolated value is a number or one of the fixed names above.
    let text = if json {
        let body = match line {
            Line::State(observed) => {
                let state = match observed.state {
                    State::Active => "active",
                    State::Idle => "idle",
                    State::Unknown => "unknown",
                };
                match observed.reason {
                    Some(reason) => {
                        format!(r#""state":"{state}","reason":"{}""#, reason.name())
                    }
                    None => format!(r#""state":"{state}""#),
                }
            }
            Line::Gap {
                gap_ms,
                suspended_ms,
            } => format!(r#""event":"gap","gap_ms":{gap_ms},"suspended_ms":{suspended_ms}"#),
            Line::Ended => r#""event":"ended""#.into(),
        };
        format!(r#"{{"version":1,{body},"elapsed_ms":{elapsed_ms},"time":"{time}"}}"#)
    } else {
        let body = match line {
            Line::State(observed) => match observed.reason {
                Some(reason) => format!("state {:?} reason={}", observed.state, reason.name()),
                None => format!("state {:?}", observed.state),
            },
            Line::Gap {
                gap_ms,
                suspended_ms,
            } => format!("gap gap_ms={gap_ms} suspended_ms={suspended_ms}"),
            Line::Ended => "ended".into(),
        };
        format!(
            "+{}.{:03}s {time} {body}",
            elapsed_ms / 1000,
            elapsed_ms % 1000
        )
    };
    writeln!(output, "{text}")
        .and_then(|()| output.flush())
        .map_err(|_| Failure::Output)
}

/// RFC 3339 UTC with milliseconds (proleptic Gregorian, post-1970 input).
fn utc(unix_ms: u64) -> String {
    let seconds = unix_ms / 1000;
    let (days, day_seconds) = (seconds / 86_400, seconds % 86_400);
    // Civil-from-days with a March-based year, so the leap day falls last.
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        day_seconds / 3600,
        day_seconds / 60 % 60,
        day_seconds % 60,
        unix_ms % 1000
    )
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) struct System<F: FnMut() -> Observed> {
    #[cfg(not(windows))]
    started: std::time::Instant,
    observe: F,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl<F: FnMut() -> Observed> System<F> {
    pub(crate) fn new(observe: F) -> Self {
        Self {
            #[cfg(not(windows))]
            started: std::time::Instant::now(),
            observe,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl<F: FnMut() -> Observed> Environment for System<F> {
    fn now(&mut self) -> Option<Moment> {
        use crate::freshness::{BootClock, SystemBootClock};
        Some(Moment {
            boot_ms: SystemBootClock.now_ms().ok()?,
            // std's Instant excludes suspend on both Linux and macOS.
            #[cfg(not(windows))]
            running_ms: u64::try_from(self.started.elapsed().as_millis()).ok()?,
            // On Windows it includes sleep; the unbiased interrupt time does not.
            #[cfg(windows)]
            running_ms: crate::windows_session::awake_ms()?,
            wall_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|since| u64::try_from(since.as_millis()).ok())?,
        })
    }
    fn observe(&mut self) -> Observed {
        (self.observe)()
    }
    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Injected clock and observations: each step is (from boot ms, observation).
    struct Script {
        boot: u64,
        suspended: u64,
        steps: Vec<(u64, Observed)>,
        suspend: Option<(u64, u64)>,
        stall: Option<(u64, u64)>,
    }
    impl Script {
        fn new(steps: &[(u64, Observed)]) -> Self {
            Self {
                boot: 0,
                suspended: 0,
                steps: steps.to_vec(),
                suspend: None,
                stall: None,
            }
        }
    }
    impl Environment for Script {
        fn now(&mut self) -> Option<Moment> {
            Some(Moment {
                boot_ms: self.boot,
                running_ms: self.boot - self.suspended,
                wall_ms: self.boot,
            })
        }
        fn observe(&mut self) -> Observed {
            self.steps
                .iter()
                .rev()
                .find(|(from, _)| *from <= self.boot)
                .map_or(Observed::unknown(Reason::Starting), |(_, seen)| *seen)
        }
        fn sleep(&mut self, duration: Duration) {
            self.boot += u64::try_from(duration.as_millis()).unwrap();
            if let Some((_, length)) = self.suspend.filter(|(at, _)| self.boot >= *at) {
                self.boot += length;
                self.suspended += length;
                self.suspend = None;
            }
            if let Some((_, length)) = self.stall.filter(|(at, _)| self.boot >= *at) {
                self.boot += length;
                self.stall = None;
            }
        }
    }

    const ACTIVE: Observed = Observed {
        state: State::Active,
        reason: None,
    };
    const IDLE: Observed = Observed {
        state: State::Idle,
        reason: None,
    };

    /// Lines without the wall-clock column.
    fn lines(script: &mut Script, seconds: u64) -> Vec<String> {
        let mut output = Vec::new();
        run(script, seconds, false, &mut output).unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| {
                let mut parts = line.splitn(3, ' ');
                let elapsed = parts.next().unwrap();
                format!("{elapsed} {}", parts.nth(1).unwrap())
            })
            .collect()
    }

    #[test]
    fn each_transition_is_printed_once_and_the_duration_ends_the_run() {
        let mut script = Script::new(&[(50, ACTIVE), (500, IDLE), (900, ACTIVE)]);
        assert_eq!(
            lines(&mut script, 2),
            [
                "+0.050s state Active",
                "+0.500s state Idle",
                "+0.900s state Active",
                "+2.000s ended",
            ]
        );
        assert_eq!(script.boot, 2000);
    }

    #[test]
    fn unknown_and_binding_loss_are_distinct_and_never_repeated() {
        let mut script = Script::new(&[
            (0, ACTIVE),
            (100, Observed::unknown(Reason::QueryFailed)),
            (200, Observed::unknown(Reason::BindingLost)),
        ]);
        assert_eq!(
            lines(&mut script, 1),
            [
                "+0.000s state Active",
                "+0.100s state Unknown reason=query_failed",
                "+0.200s state Unknown reason=binding_lost",
                "+1.000s ended",
            ]
        );
    }

    #[test]
    fn confirmation_is_reported_only_when_it_interrupts_active() {
        let confirming = Observed::unknown(Reason::Confirming);
        let mut script = Script::new(&[
            (0, IDLE),
            (100, confirming),
            (200, ACTIVE),
            (300, confirming),
            (400, ACTIVE),
        ]);
        assert_eq!(
            lines(&mut script, 1),
            [
                "+0.000s state Idle",
                "+0.200s state Active",
                "+0.300s state Unknown reason=confirming",
                "+0.400s state Active",
                "+1.000s ended",
            ]
        );
    }

    #[test]
    fn suspend_is_an_explicit_gap_and_the_state_is_reported_again() {
        let mut script = Script::new(&[(0, ACTIVE)]);
        script.suspend = Some((500, 20_000));
        assert_eq!(
            lines(&mut script, 30),
            [
                "+0.000s state Active",
                "+20.500s gap gap_ms=20025 suspended_ms=20000",
                "+20.500s state Active",
                "+30.000s ended",
            ]
        );
    }

    #[test]
    fn a_stall_without_suspend_and_a_sleep_past_the_deadline_are_gaps() {
        let mut script = Script::new(&[(0, IDLE)]);
        script.stall = Some((100, 1500));
        assert_eq!(
            lines(&mut script, 2)[1..3],
            [
                "+1.600s gap gap_ms=1525 suspended_ms=0",
                "+1.600s state Idle"
            ]
        );
        let mut script = Script::new(&[(0, IDLE)]);
        script.suspend = Some((100, 60_000));
        assert_eq!(
            lines(&mut script, 2)[1..],
            [
                "+60.100s gap gap_ms=60025 suspended_ms=60000",
                "+60.100s ended"
            ]
        );
    }

    #[test]
    fn a_session_which_never_becomes_usable_prints_nothing() {
        let mut script = Script::new(&[(0, Observed::unknown(Reason::SourceUnavailable))]);
        let mut output = Vec::new();
        assert_eq!(
            run(&mut script, 60, false, &mut output),
            Err(Failure::Unavailable)
        );
        assert!(output.is_empty());
        assert_eq!(script.boot, SETTLE_MS);
    }

    #[test]
    fn json_records_are_versioned_and_carry_fixed_fields_only() {
        let mut script = Script::new(&[(0, ACTIVE), (100, Observed::unknown(Reason::Stale))]);
        script.suspend = Some((200, 5000));
        let mut output = Vec::new();
        run(&mut script, 6, true, &mut output).unwrap();
        let records: Vec<serde_json::Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            records[..3],
            [
                serde_json::json!({"version":1,"state":"active","elapsed_ms":0,"time":"1970-01-01T00:00:00.000Z"}),
                serde_json::json!({"version":1,"state":"unknown","reason":"stale","elapsed_ms":100,"time":"1970-01-01T00:00:00.100Z"}),
                serde_json::json!({"version":1,"event":"gap","gap_ms":5025,"suspended_ms":5000,"elapsed_ms":5200,"time":"1970-01-01T00:00:05.200Z"}),
            ]
        );
        assert_eq!(records.last().unwrap()["event"], "ended");
    }

    #[test]
    fn utc_formatting_handles_leap_days_and_year_boundaries() {
        assert_eq!(utc(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
        assert_eq!(utc(1_798_761_600_000), "2027-01-01T00:00:00.000Z");
    }
}
