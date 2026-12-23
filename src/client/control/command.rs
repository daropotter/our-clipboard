//! `client status`, `pause`, `resume` and `stop`: ask or control the running client of a profile.
use super::{
    Notice,
    wire::{Request, Status, VERSION, Wanted},
};
use crate::transport::pilot::host::State;
use std::{path::PathBuf, time::Duration};

/// Exit code when no client runs, apart from 2 for every error.
const NOT_RUNNING: u8 = 3;
/// How long a command waits until the client has done what it accepted. Longer than one TCP
/// connect, during which a session does not notice it.
const CONFIRMED_WITHIN: Duration = Duration::from_secs(15);
const HELP: &str = "Usage: our-clipboard client status|pause|resume|stop [--profile PROFILE] [--json]\n\nAsks or controls the client which runs with this identity profile (default: default) through its local control socket. Nothing is sent over the network, and no answer holds clipboard contents.\n\npause ends the session: connections close and text which was not delivered is dropped. The client keeps running without a session until resume, which starts a new one with a new quiet period; nothing copied in between is sent or received. A Pause marker still ends the client itself. stop ends the client. Each waits up to 15 seconds until it is done, and repeating one is harmless.\n\nExit codes: 0 done, 3 no client is running, 2 any other failure. Not available on Windows yet. See docs/CLIENT.md.";

#[derive(Debug)]
enum Outcome {
    Status(Status),
    Stopped,
    NotRunning,
}
/// Handle and print a control command, and return its exit code. None if it is another command.
pub fn run(args: &[String]) -> Option<u8> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (request, options) = match args.as_slice() {
        ["status", options @ ..] => (Request::Status, options),
        ["pause", options @ ..] => (Request::Pause, options),
        ["resume", options @ ..] => (Request::Resume, options),
        ["stop", options @ ..] => (Request::Stop, options),
        _ => return None,
    };
    if let ["--help" | "-h"] = options {
        println!("{HELP}");
        return Some(0);
    }
    let result = parse(options).and_then(|(profile, json)| {
        let outcome = execute(&directory(profile)?, request)?;
        Ok((show(&outcome, profile, json), outcome))
    });
    Some(match result {
        Ok((text, outcome)) => {
            println!("{text}");
            match outcome {
                Outcome::Status(_) | Outcome::Stopped => 0,
                Outcome::NotRunning => NOT_RUNNING,
            }
        }
        Err(message) => {
            eprintln!("{message}");
            2
        }
    })
}
fn parse<'a>(mut options: &[&'a str]) -> Result<(&'a str, bool), &'static str> {
    const INVALID: &str = "Unknown, repeated or incomplete option; see client status --help.";
    let (mut profile, mut json) = (None, false);
    loop {
        options = match options {
            [] => return Ok((profile.unwrap_or("default"), json)),
            ["--json", rest @ ..] if !json => {
                json = true;
                rest
            }
            ["--profile", name, rest @ ..] if profile.is_none() => {
                profile = Some(*name);
                rest
            }
            _ => return Err(INVALID),
        }
    }
}

#[cfg(windows)]
fn directory(_: &str) -> Result<PathBuf, &'static str> {
    Err(
        "Controlling a running client is not available on Windows yet. Use its status records, a Pause marker or Ctrl+C.",
    )
}
#[cfg(all(not(windows), feature = "os-keyring"))]
fn directory(profile: &str) -> Result<PathBuf, &'static str> {
    crate::identity::profile_directory(profile).map_err(|e| e.message())
}
#[cfg(all(not(windows), not(feature = "os-keyring")))]
fn directory(_: &str) -> Result<PathBuf, &'static str> {
    Err("Identity profiles require the os-keyring feature, which this build does not have.")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn execute(directory: &std::path::Path, request: Request) -> Result<Outcome, &'static str> {
    use super::{
        endpoint::{CallError, call},
        wire::{Answer, Reason},
    };
    use std::time::Instant;
    let mut status = match call(directory, request) {
        Ok(Answer::Ok { status }) => status,
        Ok(Answer::Refused { reason }) => {
            return Err(match reason {
                Reason::UnsupportedVersion | Reason::UnknownRequest => {
                    "The running client is of another version and does not know this request; nothing was done."
                }
                Reason::InvalidRequest => "The client refused the request as invalid.",
                Reason::Stopping => "The client is already stopping.",
            });
        }
        Err(CallError::NotRunning) => return Ok(Outcome::NotRunning),
        Err(CallError::Failed(message)) => return Err(message),
    };
    let until = Instant::now() + CONFIRMED_WITHIN;
    while !done(request, &status)? {
        if Instant::now() >= until {
            return Err(
                "The client accepted the request but has not finished it yet; ask again with client status.",
            );
        }
        std::thread::sleep(Duration::from_millis(50));
        match call(directory, Request::Status) {
            Ok(Answer::Ok { status: now }) => status = now,
            Err(CallError::NotRunning) if request == Request::Stop => return Ok(Outcome::Stopped),
            Err(CallError::NotRunning) => {
                return Err(ENDED);
            }
            // An ending client leaves callers without an answer.
            Ok(Answer::Refused { .. }) | Err(CallError::Failed(_)) => {}
        }
    }
    Ok(Outcome::Status(status))
}
const ENDED: &str = "The client has ended instead; see its own output.";
/// Whether the client has done what was asked. Fails if another command came in between.
fn done(request: Request, status: &Status) -> Result<bool, &'static str> {
    let settled = !status.pending;
    let (wanted, done) = match request {
        Request::Status => return Ok(true),
        Request::Pause => (Wanted::Pause, settled && status.state == State::Paused),
        // Until then it is not known whether the session can start.
        Request::Resume if settled && matches!(status.state, State::Failed | State::Ended) => {
            return Err(ENDED);
        }
        Request::Resume => (
            Wanted::Run,
            settled && !matches!(status.state, State::Paused | State::Starting),
        ),
        // Shown by nobody being there any more.
        Request::Stop => (Wanted::Stop, false),
    };
    if status.requested == wanted {
        Ok(done)
    } else {
        Err("Another command has changed what the client does; ask it with client status.")
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn execute(_: &std::path::Path, _: Request) -> Result<Outcome, &'static str> {
    Err("Controlling a running client is not available on this system.")
}

fn show(outcome: &Outcome, profile: &str, json: bool) -> String {
    match outcome {
        Outcome::NotRunning | Outcome::Stopped if json => {
            serde_json::json!({"version": VERSION, "running": false}).to_string()
        }
        Outcome::Stopped => format!("The client with profile {profile} has stopped."),
        Outcome::NotRunning => format!("No client is running with profile {profile}."),
        Outcome::Status(status) if json => {
            let mut value = serde_json::json!(status);
            value["version"] = VERSION.into();
            value["running"] = true.into();
            value.to_string()
        }
        Outcome::Status(status) => human(status),
    }
}
fn human(status: &Status) -> String {
    let name = |state| {
        serde_json::to_value(state)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_default()
    };
    let retry =
        |delay: Option<u64>| delay.map_or(String::new(), |ms| format!(" (retries within {ms} ms)"));
    let mut text = format!("State: {}{}", name(status.state), retry(status.retry_in_ms));
    match status.requested {
        Wanted::Run => {}
        Wanted::Pause if status.state == State::Paused => {
            text += "\nNo session. Start a new one with client resume.";
        }
        Wanted::Pause => text += "\nPause was requested.",
        Wanted::Stop => text += "\nStop was requested.",
    }
    for reason in &status.reasons {
        text += &format!("\n{}", Notice::describe(reason));
    }
    for link in &status.links {
        text += &format!(
            "\nLink {}: {}{}",
            link.link,
            name(link.link_state),
            retry(link.retry_in_ms)
        );
        for reason in &link.reasons {
            text += &format!("\n  {}", Notice::describe(reason));
        }
    }
    if let Some(error) = status.last_error {
        text += &format!("\nLast error: {}", name(error));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::control::wire::LinkStatus;

    #[test]
    fn options_are_exact() {
        assert_eq!(parse(&[]), Ok(("default", false)));
        assert_eq!(parse(&["--json", "--profile", "work"]), Ok(("work", true)));
        for wrong in [
            &["--profile"][..],
            &["--json", "--json"],
            &["--profile", "a", "--profile", "b"],
            &["work"],
        ] {
            assert!(parse(wrong).is_err(), "{wrong:?}");
        }
        assert_eq!(run(&["run".into()]), None);
        assert_eq!(run(&["status".into(), "extra".into()]), Some(2));
    }
    #[test]
    fn output_tells_a_running_client_from_none() {
        let status = Outcome::Status(Status {
            state: State::Ready,
            requested: Wanted::Run,
            pending: false,
            retry_in_ms: None,
            links: vec![LinkStatus {
                link: 2,
                link_state: State::Backoff,
                retry_in_ms: Some(500),
                reasons: Vec::new(),
            }],
            last_error: Some(State::Backoff),
            reasons: Vec::new(),
        });
        assert_eq!(
            show(&status, "work", false),
            "State: ready\nLink 2: backoff (retries within 500 ms)\nLast error: backoff"
        );
        let json: serde_json::Value = serde_json::from_str(&show(&status, "work", true)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"version":1,"running":true,"state":"ready","requested":"run","last_error":"backoff",
                "links":[{"link":2,"link_state":"backoff","retry_in_ms":500}]})
        );
        assert_eq!(
            show(&Outcome::NotRunning, "work", true),
            r#"{"running":false,"version":1}"#
        );
    }
    #[test]
    fn reasons_are_named_and_explained() {
        let status = Outcome::Status(Status {
            state: State::Ready,
            requested: Wanted::Run,
            pending: false,
            retry_in_ms: None,
            links: vec![LinkStatus {
                link: 1,
                link_state: State::Ready,
                retry_in_ms: None,
                reasons: vec!["ttl_too_short_for_link".into()],
            }],
            last_error: None,
            // A later version may know more reasons than this one.
            reasons: vec!["own_clock_lowered".into(), "from_the_future".into()],
        });
        assert_eq!(
            show(&status, "work", false),
            "State: ready\n\
             Clock: this device's logical clock was beyond what this computer's date and time allow, so the date is wrong now or was wrong before; it was lowered. Check this computer's date and time. Unconfirmed text is not resent. (own_clock_lowered)\n\
             Reason: from_the_future\n\
             Link 1: ready\n  \
             TTL: this connection is so slow that a received text can no longer be told from an expired one, so none is applied. Use a longer TTL on both computers. (ttl_too_short_for_link)"
        );
        let json: serde_json::Value = serde_json::from_str(&show(&status, "work", true)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"version":1,"running":true,"state":"ready","requested":"run",
                "reasons":["own_clock_lowered","from_the_future"],
                "links":[{"link":1,"link_state":"ready","reasons":["ttl_too_short_for_link"]}]})
        );
    }
    /// The answer to a command only says that it was accepted.
    #[test]
    fn a_command_is_done_when_the_state_says_so() {
        let status = |state, requested, pending| Status {
            state,
            requested,
            pending,
            retry_in_ms: None,
            links: Vec::new(),
            last_error: None,
            reasons: Vec::new(),
        };
        for (request, state, requested, expected) in [
            (Request::Pause, State::Ready, Wanted::Pause, Some(false)),
            (Request::Pause, State::Paused, Wanted::Pause, Some(true)),
            (Request::Pause, State::Ready, Wanted::Run, None),
            (Request::Resume, State::Paused, Wanted::Run, Some(false)),
            (Request::Resume, State::Starting, Wanted::Run, Some(false)),
            (Request::Resume, State::Backoff, Wanted::Run, Some(true)),
            (Request::Resume, State::Failed, Wanted::Run, None),
            (Request::Resume, State::Ended, Wanted::Stop, None),
            (Request::Stop, State::Ended, Wanted::Stop, Some(false)),
            // Another client took the place of the stopped one.
            (Request::Stop, State::Ready, Wanted::Run, None),
        ] {
            let result = done(request, &status(state, requested, false)).ok();
            assert_eq!(result, expected, "{request:?} {state:?} {requested:?}");
            // Until it is settled the state is that of the session before.
            let pending = done(request, &status(state, requested, true));
            assert_ne!(pending, Ok(true), "{request:?} {state:?} {requested:?}");
        }
    }
}
