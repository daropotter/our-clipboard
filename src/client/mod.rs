//! `client run`: one approved pair in the foreground until it is interrupted.
//! The process only connects out. Every start is a new application session.
mod backoff;
mod contact;
#[cfg(test)]
mod loopback_tests;

use crate::transport::pilot::host::Host;
use std::{path::Path, time::Duration};

/// How long one attempt stays in the relay room. Below the relay's 120 seconds,
/// so this side leaves before the relay forgets it.
const PEER_WAIT: Duration = Duration::from_secs(110);
/// Bound of one TCP connect; a Pause marker is not noticed during it.
const TCP_WAIT: Duration = Duration::from_secs(5);

const HELP: &str = "Usage: our-clipboard client run --config FILE --replace-clipboard\n       our-clipboard client run --replace-clipboard --relay wss://HOST/our-clipboard/v1 --identity-profile PROFILE --peer-name NAME --max-drift-ppm N --clock-granularity-ms N [--ttl-ms 30000] [--relay-ca FILE] [--idle-file FILE] [--pause-file FILE] [--logind-idle] [--macos-session-idle] [--experimental-wayland] [--status-json]\n\nRuns one approved pair in the foreground until interrupted. Requires OUR_CLIPBOARD_RELAY_TOKEN, an initialized identity profile and a saved peer approval on both computers; there are no offers and no duration. The first connection and lost transport are retried; a refused relay credential or peer is retried slowly. --config takes a pilot launch file with \"approved_pair\": true and without \"seconds\". Clipboard consent is required on every start. A Pause marker ends the client. See docs/CLIENT.md.";

pub fn run(args: &[String]) -> Result<String, &'static str> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let options = match args.as_slice() {
        ["--help" | "-h"] | ["run", "--help" | "-h"] => return Ok(HELP.into()),
        ["run", options @ ..] => options,
        _ => return Err("Usage: our-clipboard client run ...; see our-clipboard client --help."),
    };
    let options = session_options(options)?;
    // Identity profiles are refused on Windows until their files can be checked.
    if cfg!(windows) {
        return Err(
            "The client is not supported on Windows yet: owner-only access to identity and approval files is not verified. See docs/WINDOWS-PILOT.md.",
        );
    }
    let Some(mut host) = Host::open(&options, PEER_WAIT, TCP_WAIT)? else {
        return Ok(paused_message(&options));
    };
    let mut supervision = backoff::Backoff::new(host.role());
    match contact::first(&mut host, &mut supervision) {
        Ok(Some(link)) => host.run(link, &mut supervision)?,
        Ok(None) => {
            host.report(crate::transport::pilot::host::State::Paused, None)?;
            eprintln!("PAUSED: client stopped before meeting the peer.");
        }
        Err(message) => {
            host.finish(false)?;
            return Err(message);
        }
    }
    Ok(String::new())
}
/// Stdout carries only status records when they were requested.
fn paused_message(options: &[String]) -> String {
    if options.iter().any(|o| o == "--status-json") {
        String::new()
    } else {
        "PAUSED: client not started; remove the marker to start a new session.".into()
    }
}
/// The equivalent approved-pair pilot options. Modes, offers and durations are
/// not client settings, whether typed or read from a launch file.
fn session_options(args: &[&str]) -> Result<Vec<String>, &'static str> {
    let file = match args {
        ["--config", file, "--replace-clipboard"] | ["--replace-clipboard", "--config", file] => {
            Some(*file)
        }
        _ if args.contains(&"--config") => {
            return Err("Client --config takes only FILE and --replace-clipboard.");
        }
        _ => None,
    };
    let mut options = match file {
        Some(file) => {
            let mut options = crate::transport::pilot::host::launch_options(Path::new(file))?;
            if !options.iter().any(|o| o == "--approved-pair") {
                return Err("Client launch files need \"approved_pair\": true.");
            }
            if options.iter().any(|o| o == "--seconds") {
                return Err("The client has no duration; remove \"seconds\" from the launch file.");
            }
            options.retain(|o| o != "--reconnect");
            // Present explicitly in the caller's arguments above.
            options.push("--replace-clipboard".into());
            options
        }
        None => {
            const REFUSED: &[&str] = &[
                "--seconds",
                "--reconnect",
                "--approved-pair",
                "--room",
                "--side",
                "--offer",
                "--peer-offer",
                "--ssh",
                "--stdio",
                "--remote-program",
            ];
            if args.iter().any(|a| REFUSED.contains(a)) {
                return Err(
                    "The client always reconnects an approved pair; it takes no duration, offers, room, side or SSH options.",
                );
            }
            if !args.contains(&"--relay") {
                return Err("The client needs --config FILE or --relay with its saved peer.");
            }
            let mut options: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            options.push("--approved-pair".into());
            options
        }
    };
    options.push("--reconnect".into());
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;
    const DIRECT: &[&str] = &[
        "--replace-clipboard",
        "--relay",
        "wss://relay.invalid/our-clipboard/v1",
        "--identity-profile",
        "workstation",
        "--peer-name",
        "remote",
    ];
    #[test]
    fn a_client_is_always_a_reconnecting_approved_pair() {
        let options = session_options(DIRECT).unwrap();
        assert!(options.ends_with(&["--approved-pair".into(), "--reconnect".into()]));
        for extra in [
            "--seconds",
            "--reconnect",
            "--approved-pair",
            "--room",
            "--side",
            "--offer",
            "--peer-offer",
            "--ssh",
            "--stdio",
            "--remote-program",
        ] {
            let mut args = DIRECT.to_vec();
            args.extend([extra, "1"]);
            assert!(session_options(&args).is_err(), "accepted {extra}");
        }
        assert!(session_options(&["--replace-clipboard"]).is_err());
    }
    #[test]
    fn launch_files_need_an_approved_pair_without_a_duration_and_explicit_consent() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("client.json");
        let file = path.to_str().unwrap();
        let save = |value: &serde_json::Value| {
            std::fs::write(&path, value.to_string()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        };
        let good = serde_json::json!({"version":1,"relay":"wss://relay.invalid/our-clipboard/v1","approved_pair":true,"identity_profile":"workstation","peer_name":"remote","max_drift_ppm":1000,"clock_granularity_ms":1,"reconnect":true});
        save(&good);
        let options = session_options(&["--config", file, "--replace-clipboard"]).unwrap();
        assert_eq!(options.iter().filter(|o| *o == "--reconnect").count(), 1);
        assert!(session_options(&["--config", file]).is_err(), "no consent");
        assert!(
            session_options(&["--config", file, "--replace-clipboard", "--status-json"]).is_err()
        );
        let mut timed = good.clone();
        timed["seconds"] = 300.into();
        save(&timed);
        assert!(session_options(&["--config", file, "--replace-clipboard"]).is_err());
        let mut offers = good.clone();
        offers.as_object_mut().unwrap().remove("approved_pair");
        offers["room"] = "1".repeat(64).into();
        offers["side"] = "a".into();
        offers["offer"] = "own.offer".into();
        offers["peer_offer"] = "peer.offer".into();
        save(&offers);
        assert!(session_options(&["--config", file, "--replace-clipboard"]).is_err());
    }
}
