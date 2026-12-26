//! Whether a client could start with its settings while nobody is there to type or to confirm
//! anything. Nothing is started, connected or written, and the clipboard is not opened.
use super::*;

const NEEDS_GATE: &str = if cfg!(target_os = "macos") {
    "A client which starts by itself has to stay Idle while the screen is locked; add \"macos_session_idle\": true to the launch file."
} else if cfg!(windows) {
    "A client which starts by itself has to stay Idle while the screen is locked; add \"windows_session_idle\": true to the launch file."
} else {
    "A client which starts by itself has to stay Idle while the screen is locked; add \"logind_idle\": true to the launch file."
};
const NEEDS_MARKER: &str = "On Windows a client which starts by itself has no window and no `client stop`; add a \"pause_file\" to the launch file, so that you can end it.";
#[cfg(feature = "os-keyring")]
const NO_TOKEN: &str = "No relay token is stored for this profile, and at login nobody provides OUR_CLIPBOARD_RELAY_TOKEN. Run `client relay set` first.";

/// What the options alone say, without the credential store. True if a Pause marker exists, which
/// would end the client at once.
pub(crate) fn settings(args: &[String]) -> std::result::Result<bool, &'static str> {
    let o = options(args)?;
    platform_options(&o)?;
    // `platform_options` has refused the gates of the other systems.
    let gate = o.logind_idle || o.macos_session_idle || o.windows_session_idle;
    if !o.no_clipboard && !gate {
        return Err(NEEDS_GATE);
    }
    if cfg!(windows) && o.pause_file.is_none() {
        return Err(NEEDS_MARKER);
    }
    outbound::relay_roots(o.relay_ca.as_deref().map(Path::new)).map_err(|e| e.message())?;
    host::pause_marker(o.pause_file.as_deref())
}
/// The rest of what a start needs: a usable clipboard, the identity, whom to connect to, the
/// remembered consent and the stored token. The system may ask to unlock its credential store.
pub(crate) fn credentials(args: &[String]) -> std::result::Result<(), &'static str> {
    let o = options(args)?;
    if !o.no_clipboard {
        backend_options(&o)?;
    }
    #[cfg(feature = "os-keyring")]
    {
        let profile = o.identity_profile.as_deref().unwrap_or_default();
        let owner = Arc::new(crate::identity::open_existing(profile).map_err(|e| e.message())?);
        let directory = crate::identity::profile_directory(profile).map_err(|e| e.message())?;
        if let Some(name) = o.peer_name.as_deref() {
            let peer =
                crate::identity::load_peer(profile, name, &owner).map_err(|e| e.message())?;
            ApprovedPair::new(owner.clone(), peer).map_err(|_| NOT_ANOTHER_DEVICE)?;
            usable_state(&directory, owner.public_key(), peer)?;
        } else {
            in_a_group(&directory, owner.clone())?;
        }
        if !o.no_clipboard {
            crate::client::verify_consent(profile, &owner.public_key())?;
        }
        // Without a saved relay the client asks only the environment.
        let url = o.relay.as_deref().unwrap_or_default();
        if !crate::client::has_saved_relay(profile)
            || crate::client::stored_token(profile, &owner.public_key(), url)?.is_none()
        {
            return Err(NO_TOKEN);
        }
        Ok(())
    }
    #[cfg(not(feature = "os-keyring"))]
    Err("Starting at login needs a stored relay token, and this build has no os-keyring feature.")
}
/// Whether a client could use the admission state of an approved pair. One which already does has
/// checked it.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
fn usable_state(
    directory: &Path,
    owner: [u8; 32],
    peer: [u8; 32],
) -> std::result::Result<(), &'static str> {
    match PeerState::inspect(directory, owner, peer) {
        Ok(_) | Err(crate::freshness::StateError::Busy) => Ok(()),
        Err(error) => Err(wire::state_message(error)),
    }
}
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
const GROUP_IN_USE: &str = "The group of this profile is in use, so it could not be checked. End the client or the pairing which uses it, and run this again.";
/// Whether the profile is a member of a group with another device. A pairing which was approved here
/// but never completed is no membership.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
fn in_a_group(
    directory: &Path,
    owner: Arc<crate::identity::DeviceIdentity>,
) -> std::result::Result<(), &'static str> {
    use crate::membership::store::{MembershipStore, StoreError};
    match MembershipStore::open(directory, owner.public_key()) {
        Ok(store) => group::Member::new(owner, store).map(drop),
        // By a client, or by a pairing which can still be cancelled.
        Err(StoreError::Busy) => Err(GROUP_IN_USE),
        Err(error) => Err(error.message()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{pending::PendingJoin, store::tests as members};
    const GATE: &str = if cfg!(target_os = "macos") {
        "--macos-session-idle"
    } else if cfg!(windows) {
        "--windows-session-idle"
    } else {
        "--logind-idle"
    };
    fn args(extra: &[&str]) -> Vec<String> {
        let common = "--relay wss://relay.invalid/our-clipboard/v1 --group --identity-profile p --max-drift-ppm 1000 --clock-granularity-ms 1";
        common
            .split(' ')
            .chain(extra.iter().copied())
            // Windows needs one.
            .chain(
                ["--pause-file", "nonexistent-pause-marker"]
                    .into_iter()
                    .filter(|_| !extra.contains(&"--pause-file")),
            )
            .map(str::to_owned)
            .collect()
    }
    #[test]
    fn a_clipboard_needs_the_gate_of_this_system() {
        let consent = "--replace-clipboard";
        assert_eq!(settings(&args(&[consent])), Err(NEEDS_GATE));
        assert_eq!(settings(&args(&[consent, GATE])), Ok(false));
        // An Idle marker is set by hand, and nobody is there.
        assert_eq!(
            settings(&args(&[consent, "--idle-file", "i"])),
            Err(NEEDS_GATE)
        );
        assert_eq!(settings(&args(&["--no-clipboard"])), Ok(false));
        let other = if cfg!(windows) {
            "--logind-idle"
        } else {
            "--windows-session-idle"
        };
        assert!(settings(&args(&[consent, other])).is_err());
        assert!(settings(&args(&[GATE])).is_err(), "no consent");
    }
    #[test]
    fn a_pause_marker_is_told_and_an_unusable_ca_refused() {
        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("pause");
        let file = marker.to_str().unwrap();
        let paused = || settings(&args(&["--no-clipboard", "--pause-file", file]));
        assert_eq!(paused(), Ok(false));
        std::fs::write(&marker, b"").unwrap();
        assert_eq!(paused(), Ok(true));
        assert!(settings(&args(&["--no-clipboard", "--relay-ca", file])).is_err());
    }
    /// Nothing else could end a client there which has no window.
    #[test]
    fn windows_needs_a_pause_marker() {
        let mut args = args(&["--no-clipboard"]);
        args.truncate(args.len() - 2);
        let expected = if cfg!(windows) {
            Err(NEEDS_MARKER)
        } else {
            Ok(false)
        };
        assert_eq!(settings(&args), expected);
    }
    #[test]
    fn the_state_of_a_pair_may_be_missing_or_in_use_but_not_damaged() {
        let _serial = members::serial();
        let (owner, peer) = (members::key(members::OWNER), members::key(2));
        let profile = members::profile();
        assert_eq!(usable_state(profile.path(), owner, peer), Ok(()));
        let running = PeerState::acquire(profile.path(), owner, peer).unwrap();
        assert_eq!(usable_state(profile.path(), owner, peer), Ok(()));
        drop(running);
        let record = format!("peers/{}.state", PeerState::identifier(owner, peer));
        crate::private::create_new(&profile.path().join(record)).unwrap();
        assert!(usable_state(profile.path(), owner, peer).is_err());
    }
    #[test]
    fn only_a_member_with_another_device_is_in_a_group() {
        let _serial = members::serial();
        let owner = || Arc::new(members::device(members::OWNER));
        let genesis = members::genesis();
        let join = members::join(&genesis, members::OWNER, 2, false);

        let pending = members::profile();
        let missing = in_a_group(pending.path(), owner());
        assert!(missing.unwrap_err().contains("no group membership"));
        // The other device of the join, which has approved it and waits for its completion.
        let other = members::device(2);
        PendingJoin::new(
            other.public_key(),
            members::key(members::OWNER),
            join.body().clone(),
        )
        .unwrap()
        .save(pending.path())
        .unwrap();
        let waiting = in_a_group(pending.path(), Arc::new(other));
        assert!(waiting.unwrap_err().contains("no group membership"));

        for (history, member) in [(vec![genesis.clone()], false), (vec![genesis, join], true)] {
            let profile = members::profile();
            let store = members::create(profile.path(), &history).unwrap();
            assert_eq!(in_a_group(profile.path(), owner()), Err(GROUP_IN_USE));
            drop(store);
            let alone = in_a_group(profile.path(), owner());
            assert_eq!(alone.is_ok(), member, "{alone:?}");
        }
    }
}
