//! `client run`: one approved pair, or a group of up to five devices, in the foreground until it is
//! interrupted.
//! The process only connects out. Every start is a new application session.
mod autostart;
mod backoff;
mod commands;
mod contact;
// Elsewhere there is no endpoint, only its types.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(dead_code)
)]
pub(crate) mod control;
mod links;
#[cfg(test)]
mod loopback_tests;
#[cfg(any(feature = "os-keyring", test))]
mod saved;
mod stored;
#[cfg(any(feature = "os-keyring", test))]
mod token;

#[cfg(feature = "os-keyring")]
pub(crate) use stored::saved_relay;
pub(crate) use stored::{has_saved_relay, stored_token, verify_consent};

use crate::transport::pilot::host::{Finished, Host, Output, State, pause_marker};
use control::Control;
pub use control::command as control_command;
use std::{path::Path, time::Duration};

/// How long one attempt stays in the relay room. Below the relay's 120 seconds,
/// so this side leaves before the relay forgets it.
const PEER_WAIT: Duration = Duration::from_secs(110);
/// Bound of one TCP connect; a Pause marker is not noticed during it.
const TCP_WAIT: Duration = Duration::from_secs(5);

const HELP: &str = "Usage: our-clipboard client run --config FILE [--replace-clipboard]\n       our-clipboard client run [--replace-clipboard] [--relay wss://HOST/our-clipboard/v1] --identity-profile PROFILE --peer-name NAME --max-drift-ppm N --clock-granularity-ms N [--ttl-ms 30000] [--relay-ca FILE] [--idle-file FILE] [--pause-file FILE] [--logind-idle] [--macos-session-idle] [--windows-session-idle] [--status-json]\n       our-clipboard client run --group ... (EXPERIMENTAL; the same options without --peer-name)\n       our-clipboard client run --group --no-clipboard ... (without --replace-clipboard, --idle-file and the session idle options)\n       our-clipboard client status|pause|resume|stop [--profile PROFILE] [--json]\n       our-clipboard client relay set|show|forget [--profile PROFILE] ...\n       our-clipboard client consent grant|show|revoke [--profile PROFILE]\n       our-clipboard client autostart enable|status|disable ...\n\nRuns one approved pair in the foreground until interrupted. Requires an initialized identity profile and a saved peer approval on both computers; there are no offers and no duration. The relay token is OUR_CLIPBOARD_RELAY_TOKEN, or the one saved by client relay set. --replace-clipboard is required unless remembered by client consent grant. On Windows --windows-session-idle is required. The first connection and lost transport are retried; a refused relay credential or peer is retried slowly. --config takes a pilot launch file with \"approved_pair\": true and without \"seconds\"; its \"relay\" may be left out when one is saved. A Pause marker ends the client; client pause ends only its session, until client resume. --group, or \"group\": true instead of \"approved_pair\" and \"peer_name\" in a launch file, connects to the other member of the profile's group (see our-clipboard pair --help) instead of an approved peer; both computers must use it, and the devices first agree on the group's membership. It is experimental until an external security review. --no-clipboard, or \"no_clipboard\": true in a launch file, never opens the clipboard of this computer and needs no display: the device only passes on what other members of the group copy. See docs/CLIENT.md.";

pub fn run(args: &[String]) -> Result<String, &'static str> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let options = match args.as_slice() {
        ["--help" | "-h"] | ["run", "--help" | "-h"] => return Ok(HELP.into()),
        ["run", options @ ..] => options,
        ["relay", rest @ ..] => return commands::relay(rest),
        ["consent", rest @ ..] => return commands::consent(rest),
        ["autostart", rest @ ..] => return autostart::run(rest),
        _ => return Err("Usage: our-clipboard client run ...; see our-clipboard client --help."),
    };
    let (options, remembered) = session_options(options, &stored::Profile)?;
    let control = Control::default();
    let _endpoint = open_control(&options, &control)?;
    let marker = value(&options, "--pause-file").map(str::to_owned);
    let mut output = Output::default();
    let started = supervise(&control, marker.as_deref(), || {
        Host::open(
            &options,
            PEER_WAIT,
            TCP_WAIT,
            remembered,
            &control,
            &mut output,
        )
    })?;
    Ok(if started {
        String::new()
    } else {
        paused_message(&options)
    })
}
/// One session after another: a command can end one and ask for the next. Everything else which
/// ends a session, a Pause marker included, ends the client. False if a marker prevented even
/// the first one.
fn supervise(
    control: &Control,
    marker: Option<&str>,
    mut open: impl FnMut() -> Result<Option<Host>, &'static str>,
) -> Result<bool, &'static str> {
    let Some(host) = open()? else {
        return Ok(false);
    };
    let mut last = session(host)?;
    while let Some(state) = control.interruption() {
        if state == State::Paused {
            eprintln!("PAUSED: the client keeps running without a session until `client resume`.");
        }
        if !control.next_session(|| pause_marker(marker))? {
            break;
        }
        eprintln!("RESUMED: starting a new session.");
        let Some(host) = open()? else { break };
        last = session(host)?;
    }
    // Stopped while paused, the client has said nothing after `paused`.
    if control.interruption() == Some(State::Ended) {
        last.stopped()?;
    }
    Ok(true)
}
/// From the first attempt to meet a peer to the end of the session.
fn session(mut host: Host) -> Result<Finished, &'static str> {
    if host.is_group() {
        let mut supervision = links::Links::new(host.stored_token());
        return host.run(None, &mut supervision);
    }
    let mut supervision = backoff::Backoff::new(host.role()).stored_token(host.stored_token());
    match contact::first(&mut host, &mut supervision) {
        Ok(Some(link)) => host.run(Some(link), &mut supervision),
        Ok(None) => {
            let state = host.interruption()?.unwrap_or(State::Paused);
            host.report(state, None)?;
            eprintln!("PAUSED: client stopped before meeting the peer.");
            Ok(host.finished())
        }
        Err(message) => {
            host.finish(false)?;
            Err(message)
        }
    }
}
/// The control endpoint of the profile, which other programs of this user can ask while the
/// client runs. None where there is none, or where the run is about to fail for want of a profile.
#[cfg(all(feature = "os-keyring", any(target_os = "linux", target_os = "macos")))]
fn open_control(
    options: &[String],
    control: &Control,
) -> Result<Option<control::endpoint::Endpoint>, &'static str> {
    let directory = value(options, "--identity-profile")
        .and_then(|profile| crate::identity::profile_directory(profile).ok())
        .filter(|directory| directory.symlink_metadata().is_ok());
    directory
        .map(|directory| control::endpoint::Endpoint::open(&directory, control.clone()))
        .transpose()
}
#[cfg(all(feature = "os-keyring", windows))]
fn open_control(
    options: &[String],
    control: &Control,
) -> Result<Option<control::windows::Endpoint>, &'static str> {
    let directory = value(options, "--identity-profile")
        .and_then(|profile| crate::identity::profile_directory(profile).ok())
        .filter(|directory| directory.symlink_metadata().is_ok());
    directory
        .map(|directory| control::windows::Endpoint::open(&directory, control.clone()))
        .transpose()
}
#[cfg(not(all(
    feature = "os-keyring",
    any(target_os = "linux", target_os = "macos", windows)
)))]
fn open_control(_: &[String], _: &Control) -> Result<Option<()>, &'static str> {
    Ok(None)
}
/// Stdout carries only status records when they were requested.
fn paused_message(options: &[String]) -> String {
    if options.iter().any(|o| o == "--status-json") {
        String::new()
    } else {
        "PAUSED: client not started; remove the marker to start a new session.".into()
    }
}
/// What earlier explicit commands saved for a profile. Nothing here reads the
/// credential store or a secret.
trait Saved {
    /// Whether a consent record exists; `Host::open` verifies it.
    fn consent(&self, profile: &str) -> bool;
    fn relay(&self, profile: &str) -> Result<Option<stored::Relay>, &'static str>;
}
fn without_clipboard(options: &[String]) -> bool {
    options.iter().any(|o| o == "--no-clipboard")
}
fn value<'a>(options: &'a [String], name: &str) -> Option<&'a str> {
    let at = options.iter().position(|o| o == name)?;
    options.get(at + 1).map(String::as_str)
}
/// The equivalent pilot options for an approved pair or a group, and whether their consent is the
/// remembered one. Modes, offers and durations are not client settings, whether
/// typed or read from a launch file.
fn session_options(args: &[&str], saved: &dyn Saved) -> Result<(Vec<String>, bool), &'static str> {
    const CONFIG_ONLY: &str = "Client --config takes only FILE and --replace-clipboard, which may be left out only after `client consent grant`, or --no-clipboard instead.";
    let explicit = args.contains(&"--replace-clipboard");
    let file = match args {
        ["--config", file, "--replace-clipboard" | "--no-clipboard"]
        | ["--replace-clipboard" | "--no-clipboard", "--config", file]
        | ["--config", file] => Some(*file),
        _ if args.contains(&"--config") => return Err(CONFIG_ONLY),
        _ => None,
    };
    let mut remembered = false;
    let mut options = match file {
        Some(file) => {
            let mut options = crate::transport::pilot::host::launch_options(Path::new(file))?;
            if !options
                .iter()
                .any(|o| o == "--approved-pair" || o == "--group")
            {
                return Err("Client launch files need \"approved_pair\": true or \"group\": true.");
            }
            if options.iter().any(|o| o == "--seconds") {
                return Err("The client has no duration; remove \"seconds\" from the launch file.");
            }
            options.retain(|o| o != "--reconnect");
            if args.contains(&"--no-clipboard") && !without_clipboard(&options) {
                options.push("--no-clipboard".into());
            }
            // Nothing is replaced, so nobody is asked. Consent which was given anyway is refused later.
            let without = without_clipboard(&options);
            if !explicit && !without {
                remembered = value(&options, "--identity-profile")
                    .is_some_and(|profile| saved.consent(profile));
                if !remembered {
                    return Err(CONFIG_ONLY);
                }
            }
            if explicit || !without {
                // Present in the caller's arguments above, or remembered.
                options.push("--replace-clipboard".into());
            }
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
            let mut options: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            if !explicit
                && !without_clipboard(&options)
                && value(&options, "--identity-profile")
                    .is_some_and(|profile| saved.consent(profile))
            {
                remembered = true;
                options.push("--replace-clipboard".into());
            }
            if !args.contains(&"--group") {
                options.push("--approved-pair".into());
            }
            options
        }
    };
    let relay = match value(&options, "--identity-profile") {
        Some(profile) => saved.relay(profile)?,
        None => None,
    };
    if !options.iter().any(|o| o == "--relay") {
        let Some(relay) = &relay else {
            return Err("The client needs --config FILE, --relay or a saved relay.");
        };
        options.extend(["--relay".into(), relay.url.clone()]);
    }
    // A saved CA belongs to the saved address only.
    if let Some(relay) = relay
        && let Some(ca) = relay.ca
        && value(&options, "--relay") == Some(relay.url.as_str())
        && !options.iter().any(|o| o == "--relay-ca")
    {
        options.extend(["--relay-ca".into(), ca]);
    }
    options.push("--reconnect".into());
    Ok((options, remembered))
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
    #[derive(Default)]
    struct Fake {
        consent: bool,
        relay: Option<stored::Relay>,
    }
    impl Saved for Fake {
        fn consent(&self, _: &str) -> bool {
            self.consent
        }
        fn relay(&self, _: &str) -> Result<Option<stored::Relay>, &'static str> {
            Ok(self.relay.clone())
        }
    }
    fn session_options(args: &[&str]) -> Result<Vec<String>, &'static str> {
        super::session_options(args, &Fake::default()).map(|(options, _)| options)
    }
    #[test]
    fn saved_settings_fill_only_what_was_not_given() {
        let url = "wss://saved.invalid/our-clipboard/v1";
        let saved = Fake {
            consent: true,
            relay: Some(stored::Relay {
                url: url.into(),
                ca: Some("/saved/ca.pem".into()),
            }),
        };
        let base = ["--identity-profile", "workstation", "--peer-name", "remote"];
        let (options, remembered) = super::session_options(&base, &saved).unwrap();
        assert!(remembered && options.iter().any(|o| o == "--replace-clipboard"));
        assert_eq!(value(&options, "--relay"), Some(url));
        assert_eq!(value(&options, "--relay-ca"), Some("/saved/ca.pem"));
        // Explicit values win, and the saved CA does not follow another address.
        let mut args = base.to_vec();
        args.extend([
            "--replace-clipboard",
            "--relay",
            "wss://other.invalid/our-clipboard/v1",
        ]);
        let (options, remembered) = super::session_options(&args, &saved).unwrap();
        assert!(!remembered);
        assert_eq!(options.iter().filter(|o| *o == "--relay").count(), 1);
        assert_eq!(value(&options, "--relay-ca"), None);
        let mut args = base.to_vec();
        args.extend(["--relay", url, "--relay-ca", "mine.pem"]);
        let (options, _) = super::session_options(&args, &saved).unwrap();
        assert_eq!(value(&options, "--relay-ca"), Some("mine.pem"));
        assert_eq!(options.iter().filter(|o| *o == "--relay-ca").count(), 1);
        // Without consent nothing adds the flag; the pilot parser then refuses.
        let mut args = base.to_vec();
        args.extend(["--relay", url]);
        let options = session_options(&args).unwrap();
        assert!(!options.iter().any(|o| o == "--replace-clipboard"));
        assert!(session_options(&base).is_err(), "no relay at all");
    }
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
    fn a_group_replaces_the_approved_pair() {
        let mut args = DIRECT[..DIRECT.len() - 2].to_vec();
        args.push("--group");
        let options = session_options(&args).unwrap();
        assert!(options.ends_with(&["--group".into(), "--reconnect".into()]));
        assert!(!options.iter().any(|o| o == "--approved-pair"));
        args.push("--approved-pair");
        assert!(session_options(&args).is_err());

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("client.json");
        let file = serde_json::json!({"version":1,"relay":"wss://relay.invalid/our-clipboard/v1","group":true,"identity_profile":"workstation","max_drift_ppm":1000,"clock_granularity_ms":1});
        std::fs::write(&path, file.to_string()).unwrap();
        crate::private::restrict(&path).unwrap();
        let args = ["--config", path.to_str().unwrap(), "--replace-clipboard"];
        let options = session_options(&args).unwrap();
        assert!(options.iter().any(|o| o == "--group"));
        assert!(!options.iter().any(|o| o == "--approved-pair"));
    }
    /// Whatever was remembered: nothing is replaced, so consent is neither needed nor taken.
    #[test]
    fn a_member_without_a_clipboard_is_asked_for_no_consent() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("client.json");
        let file = path.to_str().unwrap();
        let typed = [&DIRECT[1..DIRECT.len() - 2], &["--group"]].concat();
        for in_file in [false, true] {
            let settings = serde_json::json!({"version":1,"relay":"wss://relay.invalid/our-clipboard/v1","group":true,"identity_profile":"workstation","max_drift_ppm":1000,"clock_granularity_ms":1,"no_clipboard":in_file});
            std::fs::write(&path, settings.to_string()).unwrap();
            crate::private::restrict(&path).unwrap();
            for consent in [false, true] {
                let saved = Fake {
                    consent,
                    relay: None,
                };
                let options = |args: &[&str]| super::session_options(args, &saved);
                let mut runs = vec![
                    options(&["--config", file, "--no-clipboard"]),
                    options(&["--no-clipboard", "--config", file]),
                    options(&[&typed[..], &["--no-clipboard"]].concat()),
                ];
                if in_file {
                    runs.push(options(&["--config", file]));
                }
                for run in runs {
                    let (options, remembered) = run.unwrap();
                    assert!(!remembered);
                    let count = |name| options.iter().filter(|o| *o == name).count();
                    assert_eq!(
                        (count("--no-clipboard"), count("--replace-clipboard")),
                        (1, 0)
                    );
                }
                // The parser of all options says what is wrong with it.
                let both =
                    options(&[&typed[..], &["--no-clipboard", "--replace-clipboard"]].concat());
                assert!(both.unwrap().0.iter().any(|o| o == "--replace-clipboard"));
                let both = options(&["--config", file, "--replace-clipboard"]);
                assert!(both.unwrap().0.iter().any(|o| o == "--replace-clipboard"));
                let both = ["--config", file, "--no-clipboard", "--replace-clipboard"];
                assert!(options(&both).is_err());
            }
        }
    }
    #[test]
    fn launch_files_need_an_approved_pair_without_a_duration_and_explicit_consent() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("client.json");
        let file = path.to_str().unwrap();
        let save = |value: &serde_json::Value| {
            std::fs::write(&path, value.to_string()).unwrap();
            crate::private::restrict(&path).unwrap();
        };
        let good = serde_json::json!({"version":1,"relay":"wss://relay.invalid/our-clipboard/v1","approved_pair":true,"identity_profile":"workstation","peer_name":"remote","max_drift_ppm":1000,"clock_granularity_ms":1,"reconnect":true});
        save(&good);
        let options = session_options(&["--config", file, "--replace-clipboard"]).unwrap();
        assert_eq!(options.iter().filter(|o| *o == "--reconnect").count(), 1);
        assert!(session_options(&["--config", file]).is_err(), "no consent");
        let consented = Fake {
            consent: true,
            relay: None,
        };
        let (options, remembered) =
            super::session_options(&["--config", file], &consented).unwrap();
        assert!(remembered && options.iter().any(|o| o == "--replace-clipboard"));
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
