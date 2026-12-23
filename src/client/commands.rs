//! `client relay` and `client consent`: the only writers of saved client state.
#[cfg(feature = "os-keyring")]
use super::{
    saved,
    stored::{self, Relay},
    token,
};
#[cfg(feature = "os-keyring")]
use crate::identity::{self, IdentityError};

const RELAY_HELP: &str = "Usage: our-clipboard client relay set --relay wss://HOST/our-clipboard/v1 [--relay-ca FILE] [--token-file FILE] [--profile PROFILE]\n       our-clipboard client relay show [--profile PROFILE]\n       our-clipboard client relay forget [--profile PROFILE]\n\nset saves the address in the profile directory and the token in the system credential store. The token is read without echo from the terminal, from standard input when it is not a terminal, or from an owner-only --token-file; never from an argument. show never prints it. forget removes both.";
const CONSENT_HELP: &str = "Usage: our-clipboard client consent grant|show|revoke [--profile PROFILE]\n\ngrant remembers, after confirmation in a terminal, that client run may replace this computer's clipboard for this profile without --replace-clipboard. revoke withdraws it for later starts.";
#[cfg(not(feature = "os-keyring"))]
const NO_STORE: &str = "The system credential store is unavailable: this build has no os-keyring feature. Nothing is saved to files instead.";

#[derive(Debug, Default)]
struct Options<'a> {
    profile: Option<&'a str>,
    relay: Option<&'a str>,
    relay_ca: Option<&'a str>,
    token_file: Option<&'a str>,
}
impl<'a> Options<'a> {
    fn profile(&self) -> &'a str {
        self.profile.unwrap_or("default")
    }
}
/// Errors never repeat an argument, which may be a misplaced token.
fn options<'a>(args: &[&'a str], set: bool) -> Result<Options<'a>, &'static str> {
    const INVALID: &str = "Unknown, repeated or incomplete option; see --help. A relay token is never accepted as an argument.";
    let mut options = Options::default();
    for pair in args.chunks(2) {
        let [name, value] = pair else {
            return Err(INVALID);
        };
        let slot = match *name {
            "--profile" => &mut options.profile,
            "--relay" if set => &mut options.relay,
            "--relay-ca" if set => &mut options.relay_ca,
            "--token-file" if set => &mut options.token_file,
            _ => return Err(INVALID),
        };
        if slot.replace(value).is_some() {
            return Err(INVALID);
        }
    }
    Ok(options)
}

pub(super) fn relay(args: &[&str]) -> Result<String, &'static str> {
    let (action, rest) = match args {
        ["--help" | "-h"] | [_, "--help" | "-h"] => return Ok(RELAY_HELP.into()),
        [action @ ("set" | "show" | "forget"), rest @ ..] => (*action, rest),
        _ => return Err("Use client relay set, show or forget; see client relay --help."),
    };
    let options = options(rest, action == "set")?;
    if action == "set" && options.relay.is_none() {
        return Err("client relay set requires --relay wss://HOST/our-clipboard/v1.");
    }
    relay_action(action, &options)
}
pub(super) fn consent(args: &[&str]) -> Result<String, &'static str> {
    let (action, rest) = match args {
        ["--help" | "-h"] | [_, "--help" | "-h"] => return Ok(CONSENT_HELP.into()),
        [action @ ("grant" | "show" | "revoke"), rest @ ..] => (*action, rest),
        _ => return Err("Use client consent grant, show or revoke; see client consent --help."),
    };
    let options = options(rest, false)?;
    consent_action(action, &options)
}

#[cfg(not(feature = "os-keyring"))]
fn relay_action(_: &str, options: &Options) -> Result<String, &'static str> {
    let _ = (
        options.profile(),
        options.relay,
        options.relay_ca,
        options.token_file,
    );
    Err(NO_STORE)
}
#[cfg(not(feature = "os-keyring"))]
fn consent_action(_: &str, _: &Options) -> Result<String, &'static str> {
    Err(NO_STORE)
}

#[cfg(feature = "os-keyring")]
fn relay_action(action: &str, options: &Options) -> Result<String, &'static str> {
    use crate::transport::outbound;
    let profile = options.profile();
    identity::validate_profile(profile).map_err(IdentityError::message)?;
    let root = saved::root()?;
    match action {
        "set" => {
            let url = options.relay.unwrap_or_default();
            outbound::validate_relay_address(url).map_err(|_| {
                "The relay must be wss://HOST/our-clipboard/v1 without user credentials, query or fragment."
            })?;
            let ca = options.relay_ca.map(certificate).transpose()?;
            // Fails before a token is asked for when the profile cannot be used.
            let owner = identity::open_existing(profile)
                .map_err(IdentityError::message)?
                .public_key();
            let store = saved::store(profile)?;
            let token = token::input(options.token_file)?;
            let relay = Relay {
                url: url.into(),
                ca,
            };
            saved::save_relay(&store, &root, profile, &owner, &relay, &token)?;
            Ok(format!(
                "Relay saved for profile {profile}.\nAddress: {url}\nRelay token: stored in the system credential store\nRemove both with: our-clipboard client relay forget --profile {profile}"
            ))
        }
        "show" => {
            let relay = stored::saved_relay(profile)?;
            let status = saved::token_status(&saved::store(profile)?, relay.as_ref())?;
            let address = relay.as_ref().map_or("not saved", |r| r.url.as_str());
            let ca = relay
                .as_ref()
                .and_then(|r| r.ca.as_deref())
                .unwrap_or("default roots");
            Ok(format!(
                "Profile: {profile}\nRelay address: {address}\nRelay CA: {ca}\nRelay token: {status}"
            ))
        }
        _ => {
            saved::forget(&saved::store(profile)?, &root, profile)?;
            Ok(format!(
                "No relay address or token remains saved for profile {profile}. A running client keeps what it loaded."
            ))
        }
    }
}
/// The absolute path of a usable CA file.
#[cfg(feature = "os-keyring")]
fn certificate(path: &str) -> Result<String, &'static str> {
    const INVALID: &str = "Relay CA file is invalid or inaccessible; nothing was saved.";
    let path = std::path::Path::new(path)
        .canonicalize()
        .map_err(|_| INVALID)?;
    crate::transport::outbound::relay_roots(Some(&path)).map_err(|_| INVALID)?;
    path.to_str().map(str::to_owned).ok_or(INVALID)
}

#[cfg(feature = "os-keyring")]
fn consent_action(action: &str, options: &Options) -> Result<String, &'static str> {
    use std::io::{BufRead, IsTerminal, Read};
    let profile = options.profile();
    identity::validate_profile(profile).map_err(IdentityError::message)?;
    let root = saved::root()?;
    match action {
        "grant" => {
            if !std::io::stdin().is_terminal() {
                return Err(
                    "client consent grant needs a terminal, so that a person reads and confirms it. Nothing was saved.",
                );
            }
            let owner = identity::open_existing(profile).map_err(IdentityError::message)?;
            eprintln!(
                "Remember clipboard consent for profile {profile} on this device?\nDevice: {}\nWhile it is remembered, `client run` with this profile needs no --replace-clipboard: text copied on the approved peer replaces this computer's clipboard, and text copied here is sent to the peer. It covers every peer and relay used with this profile, until `client consent revoke`. Revoking does not stop a client which is already running.\nType yes to remember it:",
                owner.id().fingerprint()
            );
            let mut answer = String::new();
            std::io::stdin()
                .lock()
                .take(16)
                .read_line(&mut answer)
                .map_err(|_| "Could not read the confirmation; nothing was saved.")?;
            if answer.trim() != "yes" {
                return Err("Consent was not confirmed; nothing was saved.");
            }
            saved::grant(&root, profile, &owner)?;
            Ok(format!(
                "Clipboard consent remembered for profile {profile}."
            ))
        }
        "show" => {
            // The credential store is asked only to verify an existing record.
            let state = if saved::consent_recorded(&root, profile) {
                let owner = identity::open_existing(profile).map_err(IdentityError::message)?;
                saved::consent(&root, profile, &owner.public_key())?
            } else {
                saved::Consent::Absent
            };
            Ok(format!(
                "Profile: {profile}\nClipboard consent: {}",
                match state {
                    saved::Consent::Granted => "remembered",
                    saved::Consent::Absent => "not remembered",
                    saved::Consent::Invalid => "invalid for this device identity; not used",
                }
            ))
        }
        _ => Ok(format!(
            "{} for profile {profile}. A running client is not affected.",
            if saved::revoke(&root, profile)? {
                "Remembered clipboard consent withdrawn"
            } else {
                "No clipboard consent was remembered"
            }
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn options_are_exact_and_never_echoed() {
        let set = [
            "--relay",
            "wss://relay.invalid/our-clipboard/v1",
            "--profile",
            "work",
        ];
        assert_eq!(options(&set, true).unwrap().profile(), "work");
        assert_eq!(options(&[], false).unwrap().profile(), "default");
        for args in [
            vec!["--token", "SECRET"],
            vec!["SECRET"],
            vec!["--profile", "a", "--profile", "b"],
            vec!["--profile"],
        ] {
            assert!(!options(&args, true).unwrap_err().contains("SECRET"));
        }
        assert!(options(&set, false).is_err());
        assert!(relay(&["set"]).is_err());
        assert!(relay(&["other"]).is_err());
        assert!(consent(&["grant", "--relay", "x"]).is_err());
    }
}
