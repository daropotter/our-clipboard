//! `client autostart start`: what the unit of systemd runs. The desktop may not have its clipboard ready
//! at login, and GNOME has none while the screen is locked. `client run` refuses both, rightly for
//! somebody who can try again. Here nobody can, so this waits first.
//!
//! It is no command before the start of the unit: the start would be pending meanwhile, and systemd
//! would then refuse to end the session of the desktop.
use std::time::Duration;

const PAUSE: Duration = Duration::from_secs(2);
/// Without the time in which the screen was locked.
const LIMIT: Duration = Duration::from_secs(120);
/// GNOME Shell offers its extension early in its start, and can then be busy for longer than a
/// client waits for an answer.
const STEADY: u32 = 3;

/// Becomes `client run`, which knows best what is wrong if the clipboard is still missing.
#[cfg(target_os = "linux")]
pub(super) fn run(file: &str) -> Result<String, &'static str> {
    use crate::logind::{State, probe};
    // All that `client run` refuses at once, and the gate.
    let checked = || {
        let options = super::run_options(file.as_ref())?;
        super::unattended::settings(&options)?;
        super::unattended::clipboard(&options)
    };
    let usable = checked()?;
    let began = std::time::Instant::now();
    until_usable(
        usable,
        || probe() == State::Idle,
        || began.elapsed(),
        std::thread::sleep,
    );
    // The launch file can have changed meanwhile.
    checked().map(drop)?;
    // By its path, because the program may have been replaced by a new version meanwhile.
    let program = std::env::args_os().next().unwrap_or_default();
    let mut client = std::process::Command::new(program);
    client.args(["client", "run", "--config", file]);
    let _ = std::os::unix::process::CommandExt::exec(&mut client);
    Err(super::PROGRAM)
}
/// `usable` says whether the clipboard is that of GNOME.
fn until_usable(
    mut usable: impl FnMut() -> Result<bool, &'static str>,
    mut locked: impl FnMut() -> bool,
    now: impl Fn() -> Duration,
    mut sleep: impl FnMut(Duration),
) {
    let (mut steady, mut told, mut waited) = (0, false, Duration::ZERO);
    loop {
        let began = now();
        let counts = match usable() {
            Ok(gnome) => {
                steady += 1;
                if !gnome || steady == STEADY {
                    return;
                }
                true
            }
            Err(reason) => {
                steady = 0;
                if !told {
                    eprintln!("WAITING for the clipboard of this desktop. {reason}");
                    told = true;
                }
                !locked()
            }
        };
        sleep(PAUSE);
        if counts {
            waited += now().saturating_sub(began);
        }
        if waited >= LIMIT {
            eprintln!("The clipboard is still missing; not waiting any longer.");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// The number of pauses. Each attempt gets its number, from 0, and takes a second.
    fn pauses(usable: impl Fn(u32) -> Result<bool, &'static str>, locked: fn(u32) -> bool) -> u32 {
        let (slept, now) = (Cell::new(0), Cell::new(Duration::ZERO));
        until_usable(
            || {
                now.set(now.get() + Duration::from_secs(1));
                usable(slept.get())
            },
            || locked(slept.get()),
            || now.get(),
            |time| {
                assert_eq!(time, Duration::from_secs(2));
                now.set(now.get() + time);
                slept.set(slept.get() + 1);
                assert!(slept.get() < 100_000, "no end");
            },
        );
        slept.get()
    }
    #[test]
    fn a_desktop_which_is_ready_costs_no_time() {
        assert_eq!(pauses(|_| Ok(false), |_| false), 0);
    }
    #[test]
    fn a_late_desktop_is_waited_for_but_not_forever() {
        let late = |n| if n < 20 { Err("late") } else { Ok(false) };
        assert_eq!(pauses(late, |_| false), 20);
        assert_eq!(pauses(|_| Err("never"), |_| false), 40);
    }
    #[test]
    fn a_locked_screen_may_last_all_night() {
        let night = |n| if n < 20_000 { Err("locked") } else { Ok(false) };
        assert_eq!(pauses(night, |n| n < 20_000), 20_000);
        // After the unlock the usual time is left.
        assert_eq!(pauses(|_| Err("never"), |n| n < 20_000), 20_040);
    }
    #[test]
    fn gnome_has_to_answer_several_times_in_a_row() {
        assert_eq!(pauses(|_| Ok(true), |_| false), 2);
        let busy = |n| if n == 2 { Err("busy") } else { Ok(true) };
        assert_eq!(pauses(busy, |_| false), 5);
        // One which comes and goes has an end, too.
        let flapping = |n| if n % 2 == 0 { Ok(true) } else { Err("gone") };
        assert_eq!(pauses(flapping, |_| false), 40);
    }
}
