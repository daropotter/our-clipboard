//! `client run --no-clipboard`: a member of a group which only passes on what others copy. Which options
//! make sense for it, and how consent is asked for where it does not need any.
use super::Options;

pub(super) const OPTION: &str = "--no-clipboard";
const NOT_FOR_A_GROUP: &str = "--no-clipboard is for a member of a group, which passes on what the others copy; use it with `client run --group` (launch file: \"group\": true).";
const REPLACES_NOTHING: &str =
    "With --no-clipboard no clipboard is ever replaced; remove --replace-clipboard.";
const NOTHING_TO_PROTECT: &str = "With --no-clipboard there is no clipboard to choose, or to protect while Idle; remove the Idle file, session idle and Wayland options.";

/// `consent` says that the caller has allowed to replace the clipboard.
pub(super) fn check(o: &Options, consent: bool) -> Result<(), &'static str> {
    if !o.no_clipboard {
        return Ok(());
    }
    if !o.group {
        return Err(NOT_FOR_A_GROUP);
    }
    if consent {
        return Err(REPLACES_NOTHING);
    }
    // Idle keeps a session away from the clipboard, and does nothing else which this one could need. Who
    // asks for a gate here expects more of it, or has a clipboard.
    let gated = o.logind_idle || o.macos_session_idle || o.windows_session_idle;
    if gated || o.idle_file.is_some() || o.experimental_wayland {
        return Err(NOTHING_TO_PROTECT);
    }
    Ok(())
}
/// Whether a client on Windows, where the gate has been built for it, may not run without one.
pub(super) fn needs_gate(o: &Options) -> bool {
    !o.windows_session_idle && !o.no_clipboard
}
/// Launch settings together with the consent which the caller has given, or which a check of nothing but
/// these settings goes without.
pub(super) fn consented(mut settings: Vec<String>) -> Vec<String> {
    if !settings.iter().any(|option| option == OPTION) {
        settings.push("--replace-clipboard".into());
    }
    settings
}

#[cfg(test)]
mod tests {
    use super::super::{CLIENT_ONLY, options, run};
    use super::*;

    const GROUP: &[&str] = &[
        "--relay",
        "wss://relay.invalid/our-clipboard/v1",
        "--group",
        "--identity-profile",
        "workstation",
        "--max-drift-ppm",
        "1000",
        "--clock-granularity-ms",
        "1",
        "--no-clipboard",
    ];
    fn args(options: &[&str]) -> Vec<String> {
        options.iter().map(|option| option.to_string()).collect()
    }
    #[test]
    fn a_member_without_a_clipboard_needs_no_consent_or_gate_and_refuses_what_makes_no_sense() {
        assert!(options(&args(GROUP)).is_ok_and(|o| o.no_clipboard && !needs_gate(&o)));
        assert_eq!(run(&args(GROUP)), Err(CLIENT_ONLY));
        let other = [GROUP, &["--ttl-ms", "9000", "--pause-file", "p"]].concat();
        assert!(options(&args(&other)).is_ok());
        for (extra, expected) in [
            (&["--replace-clipboard"][..], REPLACES_NOTHING),
            (&["--idle-file", "idle"], NOTHING_TO_PROTECT),
            (&["--logind-idle"], NOTHING_TO_PROTECT),
            (&["--macos-session-idle"], NOTHING_TO_PROTECT),
            (&["--windows-session-idle"], NOTHING_TO_PROTECT),
            (&["--experimental-wayland"], NOTHING_TO_PROTECT),
            (&["--no-clipboard"], "Duplicate pilot option."),
        ] {
            let refused = options(&args(&[GROUP, extra].concat()));
            assert_eq!(refused.err(), Some(expected), "{extra:?}");
        }
        // Neither for a pair, nor for a pilot of any other kind.
        let pair = GROUP.iter().map(|option| match *option {
            "--group" => "--approved-pair",
            other => other,
        });
        let pair: Vec<_> = pair.chain(["--peer-name", "remote"]).collect();
        let stdio = ["--no-clipboard", "--stdio", "--replace-clipboard"];
        for refused in [&pair[..], &stdio] {
            assert_eq!(options(&args(refused)).err(), Some(NOT_FOR_A_GROUP));
        }
    }
    #[test]
    fn every_other_member_still_needs_consent() {
        let without: Vec<_> = GROUP.iter().filter(|o| **o != OPTION).copied().collect();
        assert!(options(&args(&without)).is_err_and(|e| e.contains("--replace-clipboard")));
        let other = options(&consented(args(&without)));
        assert!(other.is_ok_and(|o| !o.no_clipboard && needs_gate(&o)));
        assert_eq!(consented(args(GROUP)), args(GROUP));
    }
}
