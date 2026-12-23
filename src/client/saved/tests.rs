use super::*;
use crate::identity::Memory;

const URL: &str = "wss://relay.invalid/our-clipboard/v1";
const TOKEN: &[u8] = b"synthetic-relay-token-0123456789-abcdef";

/// A profile directory as `identity init` leaves it.
fn profile(root: &Path, name: &str) {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(root.join(name)).unwrap();
    File::create(root.join(name).join("identity.lock")).unwrap();
}
fn relay() -> Relay {
    Relay {
        url: URL.into(),
        ca: Some("/synthetic/ca.pem".into()),
    }
}

#[test]
fn settings_and_token_are_saved_apart_and_forgotten() {
    let root = tempfile::tempdir().unwrap();
    profile(root.path(), "work");
    let store = Memory::default();
    let owner = [7; 32];
    assert!(read_relay(root.path(), "work").unwrap().is_none());
    assert_eq!(token_status(&store, None).unwrap(), "not stored");
    save_relay(&store, root.path(), "work", &owner, &relay(), TOKEN).unwrap();
    let saved = read_relay(root.path(), "work").unwrap().unwrap();
    assert_eq!((saved.url.as_str(), &saved.ca), (URL, &relay().ca));
    for entry in fs::read_dir(root.path().join("work")).unwrap() {
        let entry = entry.unwrap();
        let bytes = fs::read(entry.path()).unwrap();
        assert!(!bytes.windows(TOKEN.len()).any(|w| w == TOKEN));
        #[cfg(unix)]
        if entry.file_name() == SETTINGS {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                entry.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    assert!(token(&store, &owner, URL).unwrap().is_some());
    assert_eq!(
        token_status(&store, Some(&saved)).unwrap(),
        "stored in the system credential store"
    );
    // Neither another address nor another identity gets the token.
    assert_eq!(
        token(&store, &owner, "wss://other.invalid/our-clipboard/v1").err(),
        Some(BOUND_ELSEWHERE)
    );
    assert_eq!(token(&store, &[8; 32], URL).err(), Some(BOUND_ELSEWHERE));
    let other = Relay {
        url: "wss://other.invalid/our-clipboard/v1".into(),
        ca: None,
    };
    assert!(
        token_status(&store, Some(&other))
            .unwrap()
            .contains("not for this address")
    );
    forget(&store, root.path(), "work").unwrap();
    assert!(store.secret.borrow().is_none());
    assert!(read_relay(root.path(), "work").unwrap().is_none());
    assert!(token(&store, &owner, URL).unwrap().is_none());
    forget(&store, root.path(), "work").unwrap();
    forget(&store, root.path(), "absent").unwrap();
    assert!(!root.path().join("absent").exists());
}

#[test]
fn an_unavailable_store_changes_nothing_and_has_no_file_fallback() {
    let root = tempfile::tempdir().unwrap();
    profile(root.path(), "work");
    let store = Memory::default();
    store.unavailable.set(true);
    let owner = [7; 32];
    assert_eq!(
        save_relay(&store, root.path(), "work", &owner, &relay(), TOKEN),
        Err(STORE)
    );
    assert!(read_relay(root.path(), "work").unwrap().is_none());
    assert_eq!(token(&store, &owner, URL).err(), Some(STORE));
    assert_eq!(token_status(&store, None), Err(STORE));
    store.unavailable.set(false);
    save_relay(&store, root.path(), "work", &owner, &relay(), TOKEN).unwrap();
    store.unavailable.set(true);
    assert_eq!(forget(&store, root.path(), "work"), Err(STORE));
    assert!(read_relay(root.path(), "work").unwrap().is_some());
}

#[test]
fn invalid_input_and_stored_values_are_refused_without_echo() {
    let root = tempfile::tempdir().unwrap();
    profile(root.path(), "work");
    let store = Memory::default();
    let owner = [7; 32];
    for (url, value) in [
        (URL, &b"short"[..]),
        (URL, &[b'a'; 257][..]),
        (URL, &b"synthetic relay token with spaces 0123456789"[..]),
        ("ws://relay.invalid/our-clipboard/v1", TOKEN),
    ] {
        let relay = Relay {
            url: url.into(),
            ca: None,
        };
        assert!(save_relay(&store, root.path(), "work", &owner, &relay, value).is_err());
    }
    assert_eq!(store.writes.get(), 0);
    store.secret.replace(Some(Zeroizing::new(TOKEN.to_vec())));
    assert_eq!(token(&store, &owner, URL).err(), Some(CORRUPT_TOKEN));
    for bytes in [
        &b"{}"[..],
        b"not json",
        br#"{"version":1,"relay":"ws://x"}"#,
    ] {
        write_private(&root.path().join("work"), SETTINGS, bytes).unwrap();
        assert_eq!(read_relay(root.path(), "work").err(), Some(CORRUPT));
    }
}

#[cfg(unix)]
#[test]
fn exposed_or_linked_settings_are_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempfile::tempdir().unwrap();
    profile(root.path(), "work");
    let store = Memory::default();
    save_relay(&store, root.path(), "work", &[7; 32], &relay(), TOKEN).unwrap();
    let path = root.path().join("work").join(SETTINGS);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(read_relay(root.path(), "work").err(), Some(FILES));
    fs::remove_file(&path).unwrap();
    symlink(root.path().join("elsewhere"), &path).unwrap();
    assert_eq!(read_relay(root.path(), "work").err(), Some(FILES));
}

#[test]
fn consent_is_bound_to_the_profile_and_device_key() {
    let root = tempfile::tempdir().unwrap();
    profile(root.path(), "work");
    profile(root.path(), "second");
    let owner = DeviceIdentity::from_test_seed(1);
    let key = owner.public_key();
    assert!(!consent_recorded(root.path(), "work"));
    assert_eq!(consent(root.path(), "work", &key), Ok(Consent::Absent));
    assert_eq!(revoke(root.path(), "work"), Ok(false));
    grant(root.path(), "work", &owner).unwrap();
    assert!(consent_recorded(root.path(), "work"));
    assert_eq!(consent(root.path(), "work", &key), Ok(Consent::Granted));
    let record = fs::read(root.path().join("work").join(CONSENT)).unwrap();
    // Copied to another profile, or read on another device, it grants nothing.
    write_private(&root.path().join("second"), CONSENT, &record).unwrap();
    assert_eq!(consent(root.path(), "second", &key), Ok(Consent::Invalid));
    let stranger = DeviceIdentity::from_test_seed(2).public_key();
    assert_eq!(
        consent(root.path(), "work", &stranger),
        Ok(Consent::Invalid)
    );
    for i in 0..record.len() {
        let mut bad = record.clone();
        bad[i] ^= 1;
        write_private(&root.path().join("work"), CONSENT, &bad).unwrap();
        assert_eq!(consent(root.path(), "work", &key), Ok(Consent::Invalid));
    }
    assert_eq!(revoke(root.path(), "work"), Ok(true));
    assert_eq!(consent(root.path(), "work", &key), Ok(Consent::Absent));
    assert_eq!(revoke(root.path(), "absent"), Ok(false));
    assert_eq!(
        grant(root.path(), "absent", &owner),
        Err(IdentityError::Missing.message())
    );
}
