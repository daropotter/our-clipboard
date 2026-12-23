//! `client status`: ask the running client of a profile.
use super::wire::{Request, Status, VERSION};
use std::path::PathBuf;

/// Exit code when no client runs, apart from 2 for every error.
const NOT_RUNNING: u8 = 3;
const HELP: &str = "Usage: our-clipboard client status [--profile PROFILE] [--json]\n\nAsks the client which runs with this identity profile (default: default) through its local control socket. Nothing is sent over the network, and the answer never holds clipboard contents. Exit codes: 0 answered, 3 no client is running, 2 any other failure. Not available on Windows yet. See docs/CLIENT.md.";

#[derive(Debug)]
enum Outcome {
    Status(Status),
    NotRunning,
}
/// Handle and print a control command, and return its exit code. None if it is another command.
pub fn run(args: &[String]) -> Option<u8> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (request, options) = match args.as_slice() {
        ["status", options @ ..] => (Request::Status, options),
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
                Outcome::Status(_) => 0,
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
    match call(directory, request) {
        Ok(Answer::Ok { status }) => Ok(Outcome::Status(status)),
        Ok(Answer::Refused { reason }) => Err(match reason {
            Reason::UnsupportedVersion | Reason::UnknownRequest => {
                "The running client is of another version and does not know this request; nothing was done."
            }
            Reason::InvalidRequest => "The client refused the request as invalid.",
        }),
        Err(CallError::NotRunning) => Ok(Outcome::NotRunning),
        Err(CallError::Failed(message)) => Err(message),
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn execute(_: &std::path::Path, _: Request) -> Result<Outcome, &'static str> {
    Err("Controlling a running client is not available on this system.")
}

fn show(outcome: &Outcome, profile: &str, json: bool) -> String {
    match outcome {
        Outcome::NotRunning if json => {
            serde_json::json!({"version": VERSION, "running": false}).to_string()
        }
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
    for link in &status.links {
        text += &format!(
            "\nLink {}: {}{}",
            link.link,
            name(link.link_state),
            retry(link.retry_in_ms)
        );
    }
    if let Some(error) = status.last_error {
        text += &format!("\nLast error: {}", name(error));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{client::control::wire::LinkStatus, transport::pilot::host::State};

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
            retry_in_ms: None,
            links: vec![LinkStatus {
                link: 2,
                link_state: State::Backoff,
                retry_in_ms: Some(500),
            }],
            last_error: Some(State::Backoff),
        });
        assert_eq!(
            show(&status, "work", false),
            "State: ready\nLink 2: backoff (retries within 500 ms)\nLast error: backoff"
        );
        let json: serde_json::Value = serde_json::from_str(&show(&status, "work", true)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"version":1,"running":true,"state":"ready","last_error":"backoff",
                "links":[{"link":2,"link_state":"backoff","retry_in_ms":500}]})
        );
        assert_eq!(
            show(&Outcome::NotRunning, "work", true),
            r#"{"running":false,"version":1}"#
        );
    }
}
