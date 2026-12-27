//! Whether a client could start with its settings while nobody is there to type or to confirm
//! anything. Nothing is started or connected, and the clipboard is not opened. Nothing is written either,
//! except that a leave of the group which was interrupted is finished.
use super::*;
use crate::freshness::{PeerStateStatus, StateError};

const NEEDS_GATE: &str = if cfg!(target_os = "macos") {
    "A client which starts by itself has to stay Idle while the screen is locked; add \"macos_session_idle\": true to the launch file."
} else if cfg!(windows) {
    "A client which starts by itself has to stay Idle while the screen is locked; add \"windows_session_idle\": true to the launch file."
} else {
    "A client which starts by itself has to stay Idle while the screen is locked; add \"logind_idle\": true to the launch file."
};
#[cfg(target_os = "linux")]
const NO_DISPLAY: &str = "The X server of this session cannot be reached. Run this in the desktop session, with its DISPLAY.";
#[cfg(feature = "os-keyring")]
const NO_TOKEN: &str = "No relay token is stored for this profile, and at login nobody provides OUR_CLIPBOARD_RELAY_TOKEN. Run `client relay set` first.";

/// What the options alone say, without the credential store. True if a Pause marker exists, which
/// would end the client at once.
pub(crate) fn settings(args: &[String]) -> std::result::Result<bool, &'static str> {
    let o = options(args)?;
    platform_options(&o)?;
    gated(&o)?;
    outbound::relay_roots(o.relay_ca.as_deref().map(Path::new)).map_err(|e| e.message())?;
    host::pause_marker(o.pause_file.as_deref())
}
fn gated(o: &Options) -> std::result::Result<(), &'static str> {
    // `platform_options` has refused the gates of the other systems.
    let gate = o.logind_idle || o.macos_session_idle || o.windows_session_idle;
    if !o.no_clipboard && !gate {
        return Err(NEEDS_GATE);
    }
    Ok(())
}
/// To be called at each start, because the launch file can have changed since [`settings`]. The result
/// asks whether the clipboard of this desktop can be used now; true if it is that of GNOME. With a
/// Pause marker the answer does not matter, because it ends the client before that. Fails for
/// options which waiting does not change, and without the gate, which `client run` alone does not ask
/// for everywhere. The consent is left to the client, because this reads nothing.
pub(crate) fn clipboard(
    launch: &[String],
) -> std::result::Result<impl Fn() -> std::result::Result<bool, &'static str> + use<>, &'static str>
{
    let mut args = launch.to_vec();
    if !["--no-clipboard", "--replace-clipboard"]
        .iter()
        .any(|known| args.iter().any(|a| a == known))
    {
        args.push("--replace-clipboard".into());
    }
    let o = options(&args)?;
    platform_options(&o)?;
    gated(&o)?;
    Ok(move || {
        if o.no_clipboard || host::pause_marker(o.pause_file.as_deref()) != Ok(false) {
            Ok(false)
        } else {
            backend_options(&o)
        }
    })
}
/// The rest of what a start needs: a usable clipboard, the identity, whom to connect to, the
/// remembered consent and the stored token. The system may ask to unlock its credential store.
pub(crate) fn credentials(args: &[String]) -> std::result::Result<(), &'static str> {
    let o = options(args)?;
    if !o.no_clipboard {
        backend_options(&o)?;
        // Not asked there, because the client finds out when it opens the clipboard.
        #[cfg(target_os = "linux")]
        if !crate::clipboard::wayland_selected() && x11rb::connect(None).is_err() {
            return Err(NO_DISPLAY);
        }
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
            usable_state(PeerState::inspect(&directory, owner.public_key(), peer))?;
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
/// Whether a client could use this admission state. One which already does has checked it.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
fn usable_state(
    inspected: std::result::Result<PeerStateStatus, StateError>,
) -> std::result::Result<(), &'static str> {
    match inspected {
        Ok(_) | Err(StateError::Busy) => Ok(()),
        Err(error) => Err(wire::state_message(error)),
    }
}
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
const UNREADABLE: &str = "The group membership could not be read.";
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
const GROUP_IN_USE: &str = "The group of this profile is in use, so it could not be checked. End the client or the pairing which uses it, and run this again.";
/// Whether the profile is a member of a group with another device. A pairing which was approved here
/// but never completed is no membership. The client also reads the states of the pairs with its
/// members.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
fn in_a_group(
    directory: &Path,
    owner: Arc<crate::identity::DeviceIdentity>,
) -> std::result::Result<(), &'static str> {
    use crate::membership::{pending::LocalGroup, store::StoreError};
    // As the client does it: a device which was interrupted while it left the group is no member.
    match LocalGroup::open(directory, owner.public_key()) {
        Ok(LocalGroup::Member(store)) => {
            let own = owner.public_key();
            let member = group::Member::new(owner, store)?;
            let peers = member.standing().map_err(|_| UNREADABLE)?.peers;
            for peer in peers {
                usable_state(PeerState::inspect(directory, own, peer))?;
            }
            usable_state(PeerState::inspect_group(directory, own, member.group().0))
        }
        Ok(_) => Err(StoreError::NotInitialized.message()),
        // By a client, or by a pairing which can still be cancelled.
        Err(StoreError::Busy) => Err(GROUP_IN_USE),
        Err(error) => Err(error.message()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freshness::pair_group;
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
    fn asking_for_the_clipboard_needs_no_consent_but_right_options() {
        assert!(clipboard(&args(&[GATE])).is_ok());
        assert!(clipboard(&args(&[GATE, "--replace-clipboard"])).is_ok());
        assert_eq!(clipboard(&args(&["--no-clipboard"])).unwrap()(), Ok(false));
        assert!(clipboard(&args(&["--unknown"])).is_err());
        assert_eq!(clipboard(&args(&[])).err(), Some(NEEDS_GATE));
        let other = if cfg!(windows) {
            "--logind-idle"
        } else {
            "--windows-session-idle"
        };
        assert!(clipboard(&args(&[other])).is_err());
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
    /// Leaves an empty record of the state of this pair or group.
    fn damage(profile: &Path, group: [u8; 32]) {
        let id: String = group.iter().map(|b| format!("{b:02x}")).collect();
        crate::freshness::create_private(&profile.join("peers")).unwrap();
        crate::private::create_new(&profile.join(format!("peers/{id}.state"))).unwrap();
    }
    #[test]
    fn the_state_of_a_pair_may_be_missing_or_in_use_but_not_damaged() {
        let _serial = members::serial();
        let (owner, peer) = (members::key(members::OWNER), members::key(2));
        let profile = members::profile();
        let state = || usable_state(PeerState::inspect(profile.path(), owner, peer));
        assert_eq!(state(), Ok(()));
        let running = PeerState::acquire(profile.path(), owner, peer).unwrap();
        assert_eq!(state(), Ok(()));
        drop(running);
        damage(profile.path(), pair_group(owner, peer));
        assert!(state().is_err());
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
        // One which a member has removed learns here already what it would find in its log.
        let removed = members::profile();
        let genesis = members::genesis();
        let join = members::join(&genesis, members::OWNER, 2, false);
        let gone = members::remove(&join, members::OWNER, 2);
        let mut store = crate::membership::store::MembershipStore::initialize(
            removed.path(),
            members::key(2),
            members::group(),
            &[genesis, join],
        )
        .unwrap();
        store.append(&[gone]).unwrap();
        drop(store);
        let refused = in_a_group(removed.path(), Arc::new(members::device(2)));
        assert_eq!(refused, Err(group::NO_LONGER));
        // What the client reads besides: the state of the group, and of the pairs with its members.
        let own = members::key(members::OWNER);
        let history = [
            members::genesis(),
            members::join(&members::genesis(), members::OWNER, 2, false),
        ];
        for pair in [false, true] {
            let profile = members::profile();
            let store = members::create(profile.path(), &history).unwrap();
            let group = store.group().0;
            drop(store);
            let pair = pair.then(|| pair_group(own, members::key(2)));
            damage(profile.path(), pair.unwrap_or(group));
            assert!(in_a_group(profile.path(), owner()).is_err());
        }
    }
    /// The store is still there, but the device has said already that it leaves.
    #[cfg(feature = "os-keyring")]
    #[test]
    fn an_interrupted_leave_is_no_membership() {
        use crate::membership::{farewell, store};
        let _serial = members::serial();
        let owner = Arc::new(members::device(members::OWNER));
        let genesis = members::genesis();
        let history = [
            genesis.clone(),
            members::join(&genesis, members::OWNER, 2, false),
        ];
        let profile = members::profile();
        let place = profile.path().join(store::DIRECTORY);
        // Closed again, since Windows does not let anybody read a locked file.
        drop(members::create(profile.path(), &history).unwrap());
        let files: Vec<_> = std::fs::read_dir(&place)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| (path.clone(), std::fs::read(path).unwrap()))
            .collect();
        let member = store::MembershipStore::open(profile.path(), owner.public_key()).unwrap();
        farewell::leave(profile.path(), member, &owner).unwrap();
        // As if it had ended before it deleted them.
        for (path, bytes) in files {
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, bytes).unwrap();
            crate::private::restrict(&path).unwrap();
        }
        assert!(store::MembershipStore::open(profile.path(), owner.public_key()).is_ok());
        let refused = in_a_group(profile.path(), owner);
        assert!(refused.unwrap_err().contains("no group membership"));
    }
}
